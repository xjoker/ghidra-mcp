"""PyGhidra JVM 与已打开程序的生命周期所有权。"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path, PurePosixPath
import re
import sys
from threading import RLock
from time import monotonic
from types import ModuleType
from typing import Any, Callable, Iterator
from uuid import uuid4

from . import dyld, swift_demangler
from .macho import FatSlice, MachoError, read_fat_slices, select_slice


class WorkspaceError(RuntimeError):
    """程序工作区操作失败。"""


class AnalysisCancelled(RuntimeError):
    """客户端显式取消了正在运行的自动分析。"""


_MINIMUM_GHIDRA_VERSION = (12, 2, 0)


_VERSION = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?(?:[-._\s].*)?")


def _parse_version(text: str) -> tuple[int, int, int] | None:
    match = _VERSION.fullmatch(text.strip())
    if match is None:
        return None
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch or 0)


# 12.2 的 DyldCacheExtractLoader 选项：显式打开能显著改善分析质量的公共组件。
_DYLD_COMPONENT_OPTIONS = (
    "Add libobjc.dylib",
    "Add CONST_DATA",
    "Add TEXT_STUBS",
    "Add READ_ONLY_DATA",
)

_PROGRAM_INFO_OPTIONS = (
    "Executable Format",
    "Executable MD5",
    "Executable SHA256",
    "Created With Ghidra Version",
    "Date Created",
)


def _read_ghidra_version(install_dir: Path) -> tuple[int, int, int]:
    properties = install_dir / "Ghidra" / "application.properties"
    try:
        lines = properties.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise WorkspaceError(f"无法确认 Ghidra 版本：未能读取 {properties}") from error
    for line in lines:
        key, separator, value = line.partition("=")
        if separator and key.strip() == "application.version":
            parsed = _parse_version(value)
            if parsed is not None:
                return parsed
            break
    raise WorkspaceError(f"无法确认 Ghidra 版本：{properties} 缺少有效的 application.version")


def _noop() -> None:
    return None


@dataclass(frozen=True, slots=True)
class ImportOptions:
    """导入新程序时覆盖 Ghidra 自动识别；`fat_slice` 由工作区按 `fat_arch` 解析得到。"""

    language_id: str | None = None
    compiler_spec_id: str | None = None
    loader: str | None = None
    fat_arch: str | None = None
    fat_slice: FatSlice | None = None
    dyld_image: str | None = None

    @property
    def is_default(self) -> bool:
        return (
            self.language_id is None
            and self.compiler_spec_id is None
            and self.loader is None
            and self.fat_slice is None
            and self.dyld_image is None
        )

    def identity(self) -> str:
        """参与项目标识的稳定文本，使不同导入选项落在不同项目。"""

        slice_part = (
            ""
            if self.fat_slice is None
            else f"{self.fat_slice.arch}:{self.fat_slice.offset}:{self.fat_slice.size}"
        )
        return "|".join(
            (
                self.language_id or "",
                self.compiler_spec_id or "",
                self.loader or "",
                slice_part,
                self.dyld_image or "",
            )
        )

    @property
    def program_name_suffix(self) -> str:
        if self.dyld_image is not None:
            return f"@{PurePosixPath(self.dyld_image).name}"
        return "" if self.fat_slice is None else f"@{self.fat_slice.arch}"


@dataclass(slots=True)
class _ProgramRecord:
    path: Path
    context: Any
    api: Any
    fat_arch: str | None = None


class GhidraRuntime:
    def __init__(
        self,
        install_dir: Path,
        *,
        pyghidra_module: ModuleType | Any | None = None,
        analysis_timeout_seconds: int = 3600,
    ) -> None:
        self.install_dir = install_dir.resolve()
        if pyghidra_module is None:
            import pyghidra

            pyghidra_module = pyghidra
        self.pyghidra = pyghidra_module
        self.analysis_timeout_seconds = analysis_timeout_seconds
        self._launcher: object | None = None
        self._lock = RLock()

    def ensure_started(self) -> object:
        with self._lock:
            if self._launcher is None:
                if not self.install_dir.is_dir():
                    raise WorkspaceError(f"Ghidra 安装目录不存在：{self.install_dir}")
                version = _read_ghidra_version(self.install_dir)
                if version < _MINIMUM_GHIDRA_VERSION:
                    detected = ".".join(str(part) for part in version)
                    minimum = ".".join(str(part) for part in _MINIMUM_GHIDRA_VERSION)
                    raise WorkspaceError(f"Ghidra {detected} 低于安全最低版本 {minimum}")
                self._launcher = self.pyghidra.start(install_dir=self.install_dir)
            return self._launcher

    def analyze(
        self,
        program: Any,
        *,
        publish_monitor: Callable[[Any], None] | None = None,
        cancel_requested: Callable[[], bool] | None = None,
    ) -> str:
        """运行自动分析并返回 Ghidra 分析日志（可能为空）。"""

        self.ensure_started()
        deadline = monotonic() + self.analysis_timeout_seconds
        monitor = self.pyghidra.task_monitor(self.analysis_timeout_seconds)
        if publish_monitor is not None:
            publish_monitor(monitor)
        elif cancel_requested is not None and cancel_requested():
            monitor.cancel()
        try:
            log = self.pyghidra.analyze(program, monitor=monitor)
        except BaseException:
            if cancel_requested is not None and cancel_requested():
                raise AnalysisCancelled("自动分析已由客户端取消") from None
            if monitor.isCancelled() and monotonic() >= deadline:
                raise TimeoutError(
                    f"Ghidra 自动分析超过 {self.analysis_timeout_seconds} 秒"
                ) from None
            raise
        if cancel_requested is not None and cancel_requested():
            raise AnalysisCancelled("自动分析已由客户端取消")
        if monitor.isCancelled() and monotonic() >= deadline:
            raise TimeoutError(f"Ghidra 自动分析超过 {self.analysis_timeout_seconds} 秒")
        return log if isinstance(log, str) else ""

    def program_context(
        self,
        binary: Path,
        *,
        project_location: Path | None,
        project_name: str | None,
        analyze: bool,
        import_options: ImportOptions | None = None,
    ) -> Any:
        extra: dict[str, Any] = {} if import_options is None else {"import_options": import_options}
        test_factory = getattr(self.pyghidra, "_program_context_factory", None)
        if test_factory is not None:
            return test_factory(
                binary,
                project_location=project_location,
                project_name=project_name,
                analyze=analyze,
                **extra,
            )
        return self._modern_program_context(
            binary,
            project_location=project_location,
            project_name=project_name,
            analyze=analyze,
            **extra,
        )

    @contextmanager
    def _modern_program_context(
        self,
        binary: Path,
        *,
        project_location: Path | None,
        project_name: str | None,
        analyze: bool,
        import_options: ImportOptions | None = None,
    ) -> Iterator[Any]:
        location = project_location or binary.parent
        name = project_name or f"{binary.name}_ghidra"
        project = self.pyghidra.open_project(location, name, create=True)
        options = import_options or ImportOptions()
        program_name = f"{binary.name}{options.program_name_suffix}"
        project_path = f"/{program_name}"
        try:
            existing_context = self.pyghidra.program_context(project, project_path)
            try:
                program = existing_context.__enter__()
            except FileNotFoundError:
                pass
            else:
                try:
                    if analyze:
                        self.analyze(program)
                    yield self._flat_api(program)
                except BaseException:
                    if not existing_context.__exit__(*sys.exc_info()):
                        raise
                else:
                    existing_context.__exit__(None, None, None)
                return

            close_source: Callable[[], None] = _noop
            if options.dyld_image is not None:
                source, close_source = self._open_dyld_image(binary, options.dyld_image)
            elif options.fat_slice is None:
                source = str(binary)
            else:
                source, close_source = self._open_slice_provider(
                    binary, options.fat_slice.offset, options.fat_slice.size
                )
            try:
                builder = (
                    self.pyghidra.program_loader()
                    .source(source)
                    .project(project)
                    .name(program_name)
                )
                if options.dyld_image is not None:
                    builder = builder.loaders(self._dyld_loader_class())
                    for option in _DYLD_COMPONENT_OPTIONS:
                        builder = builder.addLoaderArg(option, "true")
                if options.loader is not None:
                    builder = builder.loaders(options.loader)
                if options.language_id is not None:
                    builder = builder.language(options.language_id)
                if options.compiler_spec_id is not None:
                    builder = builder.compiler(options.compiler_spec_id)
                results = builder.load()
                consumer = self._new_consumer()
                program = results.getPrimaryDomainObject(consumer)
                try:
                    if analyze:
                        self.analyze(program)
                    results.save(self.pyghidra.task_monitor())
                    yield self._flat_api(program)
                finally:
                    program.release(consumer)
                    results.close()
            finally:
                close_source()
        finally:
            project.close()

    def _flat_api(self, program: Any) -> Any:
        from ghidra.program.flatapi import FlatProgramAPI

        return FlatProgramAPI(program)

    def _open_slice_provider(
        self, binary: Path, offset: int, size: int
    ) -> tuple[Any, Callable[[], None]]:
        """把胖二进制中的一个切片包装成 ByteProvider；返回提供者与关闭函数。"""

        from ghidra.app.util.bin import ByteProviderWrapper, FileByteProvider
        from ghidra.formats.gfilesystem import FileSystemService
        from java.io import File
        from java.nio.file import AccessMode

        file = File(str(binary))
        base = FileByteProvider(
            file, FileSystemService.getInstance().getLocalFSRL(file), AccessMode.READ
        )
        wrapper = ByteProviderWrapper(base, offset, size)

        def close() -> None:
            wrapper.close()
            base.close()

        return wrapper, close

    def _open_dyld_image(self, binary: Path, image: str) -> tuple[Any, Callable[[], None]]:
        """挂载 dyld_shared_cache 文件系统并返回镜像的 FSRL；Ghidra 按文件名在 base 旁查找子缓存。"""

        from ghidra.file.formats.ios.dyldcache import DyldCacheFileSystem
        from ghidra.formats.gfilesystem import FileSystemService
        from java.io import File

        service = FileSystemService.getInstance()
        local = service.getLocalFSRL(File(str(binary)))
        filesystem = service.mountSpecificFileSystem(
            local, DyldCacheFileSystem.class_, self.pyghidra.task_monitor()
        )
        entry = filesystem.lookup(image)
        if entry is None:
            filesystem.close()
            raise WorkspaceError(f"dyld_shared_cache 文件系统中没有镜像：{image}")
        return entry.getFSRL(), filesystem.close

    def _dyld_loader_class(self) -> Any:
        from ghidra.app.util.opinion import DyldCacheExtractLoader

        return DyldCacheExtractLoader.class_

    def _new_consumer(self) -> Any:
        from java.lang import Object

        return Object()

    def save(self, api: Any) -> None:
        """在工具返回成功前持久化当前程序数据库。"""

        api.getCurrentProgram().save("ghidra-mcp", self.pyghidra.task_monitor())


def _persistent_project_name(binary: Path, import_identity: str = "") -> str:
    digest = sha256()
    digest.update(str(binary).encode("utf-8"))
    digest.update(b"\0")
    if import_identity:
        digest.update(import_identity.encode("utf-8"))
        digest.update(b"\0")
    with binary.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return f"{binary.name}-{digest.hexdigest()[:20]}"


def _check_dyld(binary: Path, requested: ImportOptions | None) -> None:
    """dyld_shared_cache 必须配 dyld_image；dyld_image 必须指向已齐备的缓存里的真实镜像。"""

    image = None if requested is None else requested.dyld_image
    if not dyld.is_dyld_cache(binary):
        if image is not None:
            raise dyld.DyldError("文件不是 dyld_shared_cache，不能使用 dyld_image")
        return
    if image is None:
        raise dyld.DyldError(
            "该文件是 dyld_shared_cache，不能整体打开；先用 dyld_cache_images 列出镜像，"
            "再用 dyld_image 指定要打开的镜像"
        )
    info = dyld.parse_cache(binary)
    missing = dyld.missing_subcaches(binary.parent, binary.name, info)
    if missing:
        shown = ", ".join(missing[:8]) + (f" 等共 {len(missing)} 个" if len(missing) > 8 else "")
        raise dyld.DyldError(
            f"dyld_shared_cache 缺少子缓存文件：{shown}；请上传后传给 dyld_cache_images 的 "
            "subcache_file_ids，再重新 program_open"
        )
    if image not in {path for path, _ in dyld.images(binary, info)}:
        raise dyld.DyldError(
            f"缓存中没有镜像 {image}；用 dyld_cache_images 的 contains 参数搜索准确的安装路径"
        )


def _resolve_import_options(binary: Path, requested: ImportOptions | None) -> ImportOptions | None:
    """校验胖二进制切片选择；全默认的选项归一为 None，保持既有项目标识不变。"""

    _check_dyld(binary, requested)
    slices = read_fat_slices(binary)
    wanted = None if requested is None else requested.fat_arch
    if slices is None:
        if wanted is not None:
            raise MachoError("输入不是胖二进制，不能指定 fat_arch")
        return None if requested is None or requested.is_default else requested
    if wanted is None:
        available = ", ".join(item.arch for item in slices)
        raise MachoError(f"输入是胖二进制；请用 fat_arch 选择切片，可用切片：{available}")
    chosen = select_slice(slices, wanted)
    return replace(requested or ImportOptions(), fat_arch=chosen.arch, fat_slice=chosen)


class ProgramWorkspace:
    def __init__(
        self,
        runtime: GhidraRuntime,
        *,
        project_location: Path | None = None,
        input_root: Path | None = None,
    ) -> None:
        self.runtime = runtime
        self.project_location = project_location.resolve() if project_location is not None else None
        self.input_root = input_root.resolve() if input_root is not None else None
        if self.project_location is not None:
            self.project_location.mkdir(parents=True, exist_ok=True)
        self._programs: dict[str, _ProgramRecord] = {}
        self._lock = RLock()

    def open(
        self,
        binary_path: Path,
        *,
        project_location: Path | None = None,
        analyze: bool = True,
        extra_root: Path | None = None,
        import_options: ImportOptions | None = None,
    ) -> str:
        binary = binary_path.resolve()
        if self.input_root is not None:
            allowed = [self.input_root]
            if extra_root is not None:
                allowed.append(extra_root.resolve())
            if not any(binary.is_relative_to(root) for root in allowed):
                raise WorkspaceError(f"输入路径超出允许的输入根目录：{self.input_root}")
        if not binary.is_file():
            raise WorkspaceError(f"输入二进制不存在：{binary}")
        resolved = _resolve_import_options(binary, import_options)
        project_name = _persistent_project_name(
            binary, "" if resolved is None else resolved.identity()
        )
        self.runtime.ensure_started()
        effective_location = (
            project_location.resolve() if project_location is not None else self.project_location
        )
        context = self.runtime.program_context(
            binary,
            project_location=effective_location,
            project_name=project_name,
            analyze=analyze,
            import_options=resolved,
        )
        api = context.__enter__()
        try:
            if analyze:
                self.runtime.save(api)
        except BaseException:
            context.__exit__(*sys.exc_info())
            raise
        program_id = uuid4().hex
        with self._lock:
            self._programs[program_id] = _ProgramRecord(
                binary, context, api, None if resolved is None else resolved.fat_arch
            )
        return program_id

    def get(self, program_id: str) -> Any:
        with self._lock:
            try:
                return self._programs[program_id].api
            except KeyError as error:
                raise WorkspaceError(f"程序会话不存在：{program_id}") from error

    def contains(self, program_id: str) -> bool:
        """仅查询 Python 会话表，不触碰 Program 或其他 Ghidra API。"""

        with self._lock:
            return program_id in self._programs

    def list_open(self) -> list[dict[str, str]]:
        with self._lock:
            return [
                {"program_id": program_id, "path": str(record.path)}
                | ({} if record.fat_arch is None else {"fat_arch": record.fat_arch})
                for program_id, record in self._programs.items()
            ]

    def describe(self, program_id: str) -> dict[str, object]:
        program = self.get(program_id).getCurrentProgram()
        options = program.getOptions("Program Information")
        program_options = {
            name: str(options.getValueAsString(name))
            for name in _PROGRAM_INFO_OPTIONS
            if options.contains(name)
        }
        created_with = program_options.get("Created With Ghidra Version")
        created_version = _parse_version(created_with) if created_with is not None else None
        return {
            "program_id": program_id,
            "name": str(program.getName()),
            "language": str(program.getLanguageID()),
            "compiler": str(program.getCompilerSpec().getCompilerSpecID()),
            "image_base": str(program.getImageBase()),
            "format": str(program.getExecutableFormat()),
            "min_address": str(program.getMinAddress()),
            "max_address": str(program.getMaxAddress()),
            "source_languages": sorted(
                str(language.getIdAsString()) for language in program.getSourceLanguageIDs()
            ),
            "swift_demangler_available": swift_demangler.demangler_available(),
            "created_with_ghidra_version": created_with,
            "reanalysis_recommended": (
                created_version is not None and created_version < _MINIMUM_GHIDRA_VERSION
            ),
            "program_options": program_options,
        }

    def close(self, program_id: str) -> None:
        with self._lock:
            try:
                record = self._programs[program_id]
            except KeyError as error:
                raise WorkspaceError(f"程序会话不存在：{program_id}") from error
            self.runtime.save(record.api)
            del self._programs[program_id]
            record.context.__exit__(None, None, None)

    def save(self, program_id: str) -> None:
        self.runtime.save(self.get(program_id))

    def analyze(self, program_id: str) -> None:
        self.runtime.analyze(self.get(program_id).getCurrentProgram())

    def close_all(self) -> None:
        with self._lock:
            program_ids = tuple(self._programs)
        failures: list[BaseException] = []
        for program_id in program_ids:
            try:
                self.close(program_id)
            except BaseException as error:
                failures.append(error)
        if len(failures) == 1:
            raise failures[0]
        if failures:
            raise BaseExceptionGroup("关闭多个程序会话失败", failures)
