"""PyGhidra JVM 与已打开程序的生命周期所有权。"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from hashlib import sha256
import inspect
import json
import logging
import math
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import signal
import sys
import tempfile
import threading
from threading import RLock
from time import monotonic
from types import ModuleType
from typing import Any, Callable, Iterable, Iterator
from uuid import uuid4

from . import analyzers, dyld, memory_cache, observability, search_index, swift_demangler
from .analyzers import AnalysisPlan
from .cache_policy import BoundedArtifactCache, CacheLimits, DiskCacheBudget, GlobalDecompilerPool
from .concurrency import ProgramLocks
from .config import jvm_heap_argument
from .hardware import current_hardware_profile
from .macho import FatSlice, MachoError, read_fat_slices, select_slice
from .transaction import program_transaction


_LOGGER = logging.getLogger(__name__)


class WorkspaceError(RuntimeError):
    """程序工作区操作失败。"""


class AnalysisCancelled(RuntimeError):
    """客户端显式取消了正在运行的自动分析。"""


# 最低支持版本。12.2 提供本服务依赖的 DyldCacheExtractLoader 组件选项与 Swift 分析能力，
# 并已包含 12.1.3 的安全修复：导入 XML `*.bytes` 文件时的路径穿越漏洞（GP-7064）与
# 12.1.2 引入的 ELF 导入回归（GP-7061）。本服务会导入不可信二进制，因此在启动 JVM 之前拒绝更低的版本。
_MINIMUM_GHIDRA_VERSION = (12, 2, 0)
_MINIMUM_GHIDRA_VERSION_REASON = (
    "本服务依赖 12.2 的 dyld_shared_cache 导入选项与 Swift 分析，"
    "且需要 12.1.3 起的安全修复（GP-7064 XML *.bytes 路径穿越、GP-7061 ELF 导入回归）"
)


def _format_version(version: tuple[int, int, int]) -> str:
    return ".".join(str(part) for part in version)


_VERSION = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?(?:[-._\s].*)?")
_PROGRAM_ID_PREFIX = re.compile(r"[0-9a-f]{8,31}")


def _format_ambiguous_program_ids(matches: list[str], prefix: str) -> str:
    shown_len = min(32, max(12, len(prefix) + 4))
    shown = [m[:shown_len] for m in matches[:10]]
    if len(matches) > 10:
        shown.append(f"... 共 {len(matches)} 项")
    return ", ".join(shown)


def _parse_version(text: str) -> tuple[int, int, int] | None:
    match = _VERSION.fullmatch(text.strip())
    if match is None:
        return None
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch or 0)


# 12.2 的 DyldCacheExtractLoader 选项：显式打开能显著改善分析质量的公共组件。
# ProgramLoader 按 Option.getArg() 匹配加载器参数（Loader.COMMAND_LINE_ARG_PREFIX 即 "-loader"，
# 加上选项自己的 arg），而不是按显示名（"Add libobjc.dylib" 等）；显示名会被忽略并只留下警告。
_DYLD_COMPONENT_OPTIONS = (
    "-loader-libobjc",
    "-loader-constData",
    "-loader-textStubs",
    "-loader-readOnlyData",
)

# Ghidra 的“Raw Binary”加载器：ProgramLoader.Builder.loaders(String) 按加载器类的简单名查找；
# 加载器参数按 Option.getArg() 匹配（不区分大小写），BinaryLoader 的基址选项是
# Loader.COMMAND_LINE_ARG_PREFIX + "-baseAddr"。
RAW_BINARY_LOADER = "BinaryLoader"
_RAW_BINARY_BASE_ARG = "-loader-baseAddr"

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
        # Host paths go to the server log only; the client-facing text stays path-free.
        _LOGGER.error("无法确认 Ghidra 版本：未能读取 %s：%s", properties, error)
        raise WorkspaceError(
            "无法确认 Ghidra 版本：未能读取安装目录中的 application.properties"
        ) from error
    for line in lines:
        key, separator, value = line.partition("=")
        if separator and key.strip() == "application.version":
            parsed = _parse_version(value)
            if parsed is not None:
                return parsed
            break
    _LOGGER.error("无法确认 Ghidra 版本：%s 缺少有效的 application.version", properties)
    raise WorkspaceError(
        "无法确认 Ghidra 版本：安装目录中的 application.properties 缺少有效的 application.version"
    )


def _detach_current_thread_from_jvm() -> None:
    """Detach the calling thread from the JVM; a no-op when no real JVM is running."""

    import jpype

    if jpype.isJVMStarted():
        jpype.JClass("java.lang.Thread").detach()


def ensure_context_class_loader() -> None:
    """Give the calling thread the system class loader as its Java context class loader.

    Only the thread that creates the JVM gets ``ghidra.GhidraClassLoader`` as its context
    class loader; threads that JPype attaches later get null. Since the JVM is created on
    a detached helper thread (see ``GhidraRuntime._start_jvm``), every tool worker is such
    an attached thread. Java code that uses ``getContextClassLoader()`` without a null check
    (for example ``getContextClassLoader().getResource(...)``) would fail on it, and Java
    threads that Ghidra starts from a worker (analysis and decompiler pools) would inherit
    the null loader. (``ServiceLoader.load`` is not an example: it falls back to the system
    class loader when the context class loader is null.) Under PyGhidra the
    system class loader is ``GhidraClassLoader``. Leaves a non-null loader untouched, and is
    a no-op until a real JVM runs: jpype is only looked up in ``sys.modules`` so this costs
    nothing before PyGhidra is imported.
    """

    jpype = sys.modules.get("jpype")
    if jpype is None or not jpype.isJVMStarted():
        return
    thread = jpype.JClass("java.lang.Thread").currentThread()
    if thread.getContextClassLoader() is None:
        thread.setContextClassLoader(jpype.JClass("java.lang.ClassLoader").getSystemClassLoader())


# Keeps the Java-side SIGTERM handler proxy (and the handler it replaced) alive.
_JVM_SIGTERM_FORWARDER: list[Any] = []

# A Python SIGTERM handler returns this when the JVM forwarder calls it but it cannot act on
# the signal; the forwarder then hands SIGTERM to the JVM's previous handler.
SIGTERM_NOT_HANDLED: Any = object()


def _forward_jvm_sigterm_to_python() -> None:
    """Hand SIGTERM back to Python once the JVM has started.

    On start-up the JVM installs its own SIGTERM handler, which runs Java shutdown hooks
    and exits with status 143 without returning to Python, so the drain and ``close_all``
    in ``MCPService.run`` never ran. This replaces the Java handler with one that calls the
    Python-level SIGTERM handler that is current at signal time (ghidra-mcp's own handler,
    or uvicorn's while it serves HTTP). Python's SIG_IGN is honoured. When Python has the
    default disposition, the Python handler fails, or it returns ``SIGTERM_NOT_HANDLED``, it
    falls back to the JVM's previous handler, so library users that never install a handler
    keep the old behaviour. The
    handler runs on a JVM signal thread, so Python handlers reached this way must be
    thread-safe; ghidra-mcp's handler and uvicorn's only set flags. A no-op without a
    real JVM.
    """

    import jpype

    if not jpype.isJVMStarted() or _JVM_SIGTERM_FORWARDER:
        return
    previous: list[Any] = []

    @jpype.JImplements("sun.misc.SignalHandler")
    class _SigtermForwarder:
        @jpype.JOverride
        def handle(self, sig: Any) -> None:
            handler = signal.getsignal(signal.SIGTERM)
            if handler == signal.SIG_IGN:
                return
            if callable(handler):
                try:
                    if handler(signal.SIGTERM, None) is not SIGTERM_NOT_HANDLED:
                        return
                except BaseException:
                    _LOGGER.exception("Python SIGTERM handler failed; using the JVM default")
            previous[0].handle(sig)

    signal_class = jpype.JClass("sun.misc.Signal")
    forwarder = _SigtermForwarder()
    try:
        previous.append(signal_class.handle(signal_class("TERM"), forwarder))
    except Exception:
        # For example -Xrs, or SIGTERM ignored when the JVM started: the JVM then does not
        # own SIGTERM and Python's handler already receives it directly.
        _LOGGER.info("JVM does not own SIGTERM; leaving it to Python", exc_info=True)
        return
    _JVM_SIGTERM_FORWARDER.extend((forwarder, previous))


def _noop() -> None:
    return None


def _is_aarch64_program(program: Any) -> bool:
    lang_id_fn = getattr(program, "getLanguageID", None)
    if not callable(lang_id_fn):
        return False
    return "aarch64" in str(lang_id_fn()).lower()


def _is_macho_program(program: Any) -> bool:
    try:
        return analyzers.detect_program_traits(program).format_kind == "macho"
    except Exception:
        return False


def _parallel_scan_threads() -> int:
    profile = current_hardware_profile()
    return int(getattr(profile, "scan_threads", profile.engine_threads))


def _unsigned_bytes(raw: Any) -> bytes:
    """把 Java byte[]（支持 buffer protocol）或整数序列零循环转为无符号 bytes。"""

    if isinstance(raw, bytes):
        return raw
    if isinstance(raw, bytearray):
        return bytes(raw)
    try:
        return memoryview(raw).cast("B").tobytes()
    except (TypeError, ValueError):
        return bytes(int(b) & 0xFF for b in raw)


class _ValidatingBytesAdapter:
    """包装 getBytes 提供者，快速转为无符号 bytes 并校验短读。"""

    __slots__ = ("_inner",)

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def getBytes(self, addr: Any, length: int) -> bytes:
        data = _unsigned_bytes(self._inner.getBytes(addr, length))
        if len(data) != length:
            raise RuntimeError(f"Short memory read at {addr}: expected {length}, got {len(data)}")
        return data


def _normalize_addr_key(address: Any) -> str | None:
    """将地址文本归一为小写无前导零十六进制键（保留非默认地址空间前缀），仅用纯 Python。"""

    if address is None:
        return None
    text = str(address).strip().lower()
    if not text:
        return None
    prefix = ""
    if ":" in text:
        space, _, rest = text.rpartition(":")
        prefix = f"{space}:"
        text = rest.strip()
    if text.startswith("0x"):
        text = text[2:]
    try:
        return f"{prefix}{int(text, 16):x}"
    except ValueError:
        return f"{prefix}{text}"


def _parse_addr_int(address: Any) -> int | None:
    """纯 Python 解析地址文本或整数为非负整数地址；不可解析时返回 None。"""

    if isinstance(address, bool):
        return None
    if isinstance(address, int):
        return address if address >= 0 else None
    if address is None:
        return None
    text = str(address).strip().lower()
    if not text:
        return None
    if ":" in text:
        _, _, text = text.rpartition(":")
        text = text.strip()
    if text.startswith("0x"):
        text = text[2:]
    if not text:
        return None
    try:
        return int(text, 16)
    except ValueError:
        return None


def _import_seed_catalog() -> Any | None:
    """惰性导入 seed_catalog 模块（缺失时返回 None，不影响无种子路径运行）。"""

    try:
        from . import seed_catalog

        return seed_catalog
    except ImportError:
        return None


def _resolve_entry_address(api: Any, program: Any, entry_int: int) -> Any | None:
    """将整数入口地址解析为 Ghidra Address 对象。"""

    to_addr = getattr(api, "toAddr", None)
    if callable(to_addr):
        for candidate in (f"0x{entry_int:x}", f"{entry_int:x}", entry_int):
            try:
                resolved = to_addr(candidate)
            except Exception:
                resolved = None
            if resolved is not None:
                return resolved
    get_factory = getattr(program, "getAddressFactory", None)
    if callable(get_factory):
        try:
            factory = get_factory()
            space = factory.getDefaultAddressSpace() if factory is not None else None
            if space is not None:
                return space.getAddress(entry_int)
        except Exception:
            return None
    return None


def _run_materialize_commands(program: Any, entry_addr: Any) -> Any:
    """在写事务内对种子入口执行反汇编与函数创建命令，并返回创建后的 Function。"""

    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.app.cmd.function import CreateFunctionCmd

    DisassembleCommand(entry_addr, None, True).applyTo(program)
    CreateFunctionCmd(entry_addr).applyTo(program)
    func_mgr = program.getFunctionManager()
    get_at = getattr(func_mgr, "getFunctionAt", None)
    fn = get_at(entry_addr) if callable(get_at) else None
    if fn is not None:
        return fn
    return func_mgr.getFunctionContaining(entry_addr)


@dataclass(frozen=True, slots=True)
class ImportOptions:
    """导入新程序时覆盖 Ghidra 自动识别；`fat_slice` 由工作区按 `fat_arch` 解析得到。"""

    language_id: str | None = None
    compiler_spec_id: str | None = None
    loader: str | None = None
    fat_arch: str | None = None
    fat_slice: FatSlice | None = None
    dyld_image: str | None = None
    base_address: str | None = None
    symbols_sha256: str | None = None

    @property
    def is_default(self) -> bool:
        return (
            self.language_id is None
            and self.compiler_spec_id is None
            and self.loader is None
            and self.fat_slice is None
            and self.dyld_image is None
            and self.base_address is None
            and self.symbols_sha256 is None
        )

    def identity(self) -> str:
        """参与项目标识的稳定文本，使不同导入选项落在不同项目。"""

        slice_part = (
            ""
            if self.fat_slice is None
            else f"{self.fat_slice.arch}:{self.fat_slice.offset}:{self.fat_slice.size}"
        )
        parts = [
            self.language_id or "",
            self.compiler_spec_id or "",
            self.loader or "",
            slice_part,
            self.dyld_image or "",
        ]
        if self.base_address is not None:
            # 只在设置时追加，未设置基址的既有项目标识保持不变。
            parts.append(f"base={self.base_address}")
        if self.symbols_sha256 is not None:
            # 只在附加外部符号时追加，未设置符号哈希的既有项目标识保持不变。
            parts.append(f"symbols={self.symbols_sha256}")
        return "|".join(parts)

    @property
    def program_name_suffix(self) -> str:
        if self.dyld_image is not None:
            return f"@{PurePosixPath(self.dyld_image).name}"
        return "" if self.fat_slice is None else f"@{self.fat_slice.arch}"


@dataclass(slots=True)
class _ProgramRecord:
    path: Path | None
    context: Any
    api: Any
    project_key: tuple[str, str]
    fat_arch: str | None = None
    source: dict[str, object] | None = None
    last_used: float = field(default_factory=monotonic)
    name: str | None = None


def _extract_program_name(program: Any) -> str | None:
    """安全提取 Ghidra Program 名称（仅用于打开/恢复阶段缓存，绝不在全局锁内调用）。"""

    if program is None:
        return None
    get_name = getattr(program, "getName", None)
    if not callable(get_name):
        return None
    try:
        raw = str(get_name()).strip()
    except Exception:
        return None
    return raw or None


def _is_project_lock_exception(error: BaseException) -> bool:
    """判断异常链是否包含 Ghidra 项目锁冲突（LockException）。"""

    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if "LockException" in type(current).__name__:
            return True
        text = str(current)
        if "LockException" in text or "Unable to lock project" in text:
            return True
        current = current.__cause__ or current.__context__
    return False


def _unlink_project_lock_files(location: Path | None, project_name: str) -> int:
    """清理单个 Ghidra 项目遗留的 .lock / .lock~ 文件（绝不触碰以 . 开头的服务锁文件）。"""

    if location is None or not project_name or project_name.startswith("."):
        return 0
    removed = 0
    for suffix in (".lock", ".lock~"):
        candidate = location / f"{project_name}{suffix}"
        try:
            if candidate.is_file():
                candidate.unlink(missing_ok=True)
                removed += 1
        except OSError:
            pass
    return removed


@dataclass(frozen=True, slots=True)
class OpenedProgram:
    program_id: str
    reused: bool


def _merge_jvm_args(heap_arg: str, extra_args: Iterable[str]) -> tuple[str, ...]:
    """合并堆参数与附加 JVM 参数，确保 -Xmx 与完全重复参数不会重复注入。"""

    merged: list[str] = [heap_arg]
    seen: set[str] = {heap_arg}
    has_xmx = heap_arg.startswith("-Xmx")
    for raw in extra_args:
        arg = raw.strip()
        if not arg:
            continue
        if arg.startswith("-Xmx"):
            if has_xmx:
                continue
            has_xmx = True
        if arg in seen:
            continue
        seen.add(arg)
        merged.append(arg)
    return tuple(merged)


class GhidraRuntime:
    def __init__(
        self,
        install_dir: Path,
        *,
        pyghidra_module: ModuleType | Any | None = None,
        analysis_timeout_seconds: int = 3600,
        jvm_max_heap: str = "70%",
        jvm_extra_args: tuple[str, ...] = (),
    ) -> None:
        self.install_dir = install_dir.resolve()
        if pyghidra_module is None:
            import pyghidra
            from pyghidra.launcher import HeadlessPyGhidraLauncher

            pyghidra_module = pyghidra
            self._launcher_class: Any | None = HeadlessPyGhidraLauncher
        else:
            self._launcher_class = getattr(pyghidra_module, "HeadlessPyGhidraLauncher", None)
        self.pyghidra = pyghidra_module
        self.analysis_timeout_seconds = analysis_timeout_seconds
        self.jvm_args = _merge_jvm_args(jvm_heap_argument(jvm_max_heap), jvm_extra_args)
        self._launcher: object | None = None
        self._lock = RLock()
        self._program_cache_paths_resolver: (
            Callable[[Any], tuple[Path | None, Path | None]] | None
        ) = None
        self._memory_mirror_materializer: Callable[[Any], bool] | None = None

    def set_program_cache_paths_resolver(
        self,
        resolver: Callable[[Any], tuple[Path | None, Path | None]] | None,
    ) -> None:
        self._program_cache_paths_resolver = resolver

    def set_memory_mirror_materializer(
        self,
        materializer: Callable[[Any], bool] | None,
    ) -> None:
        self._memory_mirror_materializer = materializer

    def _materialize_memory_mirror(self, program: Any, mirror_bin_path: Path) -> bool:
        """在构建 .mcp_xrefs.bin 前确保只读 mmap 内存镜像 (.mcp_mem.bin) 已落盘。"""

        meta_path = memory_cache._meta_path_for(mirror_bin_path)
        if mirror_bin_path.is_file() and meta_path.is_file():
            return True
        if self._memory_mirror_materializer is not None:
            try:
                self._memory_mirror_materializer(program)
            except Exception:
                _LOGGER.warning("通过工作区物化只读内存镜像失败，尝试直接构建", exc_info=True)
            if mirror_bin_path.is_file() and meta_path.is_file():
                return True
        get_memory = getattr(program, "getMemory", None)
        if not callable(get_memory):
            return False
        try:
            memory = get_memory()
            if memory is None:
                return False
            blocks = [
                blk
                for blk in memory.getBlocks()
                if blk.isInitialized() and int(blk.getSize()) > 0
            ]
            if not blocks:
                return False
            api_obj: Any
            try:
                api_obj = self._flat_api(program)
            except Exception:

                class _MemoryBytesAdapter:
                    def getBytes(self, addr: Any, length: int) -> bytes:
                        buf = bytearray(length)
                        read_len = memory.getBytes(addr, buf)
                        if isinstance(read_len, int) and read_len != length:
                            raise RuntimeError(
                                f"Short memory read at {addr}: expected {length}, got {read_len}"
                            )
                        return bytes(buf)

                api_obj = _MemoryBytesAdapter()
            mirror = memory_cache.build_or_open_memory_mirror(
                mirror_bin_path,
                _ValidatingBytesAdapter(api_obj),
                blocks,
                _unsigned_bytes,
            )
            mirror.close()
        except Exception:
            _LOGGER.warning(
                "构建 .mcp_xrefs.bin 前物化只读内存镜像失败，跳过常量引用缓存构建", exc_info=True
            )
            return False
        return mirror_bin_path.is_file() and meta_path.is_file()

    def _maybe_build_parallel_const_refs(
        self,
        program: Any,
        monitor: Any,
        *,
        threads: int,
        mirror_bin_path: Path | None,
        xref_cache_path: Path | None,
    ) -> None:
        if (
            mirror_bin_path is None or xref_cache_path is None
        ) and self._program_cache_paths_resolver is not None:
            try:
                resolved_mirror, resolved_xref = self._program_cache_paths_resolver(program)
            except Exception:
                resolved_mirror, resolved_xref = None, None
            if mirror_bin_path is None:
                mirror_bin_path = resolved_mirror
            if xref_cache_path is None:
                xref_cache_path = resolved_xref
        if mirror_bin_path is None or xref_cache_path is None:
            return
        meta_path = memory_cache._meta_path_for(mirror_bin_path)
        if not (mirror_bin_path.is_file() and meta_path.is_file()):
            if not self._materialize_memory_mirror(program, mirror_bin_path):
                return
        build_xrefs = getattr(analyzers, "run_parallel_const_refs", None)
        if not callable(build_xrefs):
            return
        try:
            build_xrefs(program, mirror_bin_path, meta_path, xref_cache_path, threads, monitor)
        except Exception:
            _LOGGER.warning(
                "Arm64ParallelConstRefEngine buildXrefCache 失败，继续分析", exc_info=True
            )

    def ensure_started(self) -> object:
        with self._lock:
            if self._launcher is None:
                if not self.install_dir.is_dir():
                    _LOGGER.error("Ghidra 安装目录不存在：%s", self.install_dir)
                    raise WorkspaceError(
                        "Ghidra 安装目录不存在：请将 GHIDRA_INSTALL_DIR 指向有效的 Ghidra 安装目录"
                    )
                version = _read_ghidra_version(self.install_dir)
                if version < _MINIMUM_GHIDRA_VERSION:
                    detected = _format_version(version)
                    minimum = _format_version(_MINIMUM_GHIDRA_VERSION)
                    # 绝对安装路径只写服务端日志；返回给 MCP 客户端的错误只含版本与升级说明，
                    # 避免通过 Streamable HTTP 向远程客户端暴露宿主机路径。
                    _LOGGER.error(
                        "拒绝启动 JVM：%s 中的 Ghidra %s 低于最低支持版本 %s",
                        self.install_dir,
                        detected,
                        minimum,
                    )
                    raise WorkspaceError(
                        f"Ghidra {detected} 低于最低支持版本 {minimum}："
                        f"{_MINIMUM_GHIDRA_VERSION_REASON}。"
                        f"请安装 Ghidra {minimum} 或更高版本，"
                        "并将 GHIDRA_INSTALL_DIR 指向新的安装目录"
                    )
                self._launcher = self._start_jvm()
            return self._launcher

    def _launch(self) -> object:
        """经 pyghidra 的启动器带 JVM 参数启动；没有启动器的替身模块退回 ``start``。"""

        if self._launcher_class is None:
            start_fn = self.pyghidra.start
            try:
                params = inspect.signature(start_fn).parameters
                accepts_jvm_args = "jvm_args" in params or any(
                    p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()
                )
            except (TypeError, ValueError):
                accepts_jvm_args = False
            if accepts_jvm_args:
                return start_fn(install_dir=self.install_dir, jvm_args=list(self.jvm_args))
            return start_fn(install_dir=self.install_dir)
        launcher = self._launcher_class(install_dir=self.install_dir)
        launcher.add_vmargs(*self.jvm_args)
        launcher.start()
        return launcher

    def _start_jvm(self) -> object:
        """Start PyGhidra on a short-lived helper thread that detaches from the JVM before it ends.

        JNI turns the thread that creates the JVM into the non-daemon Java thread "main".
        If that thread ends without detaching (it used to be a tool worker thread), the JVM
        keeps counting it as alive, and the DestroyJavaVM call that JPype makes at
        interpreter exit waits for it forever: the process never exits after shutdown.
        The helper detaches right after start-up, so later Java calls from worker threads
        are attached by JPype as daemon threads and nothing blocks JVM shutdown.
        """

        outcome: dict[str, Any] = {}

        def start() -> None:
            try:
                outcome["launcher"] = self._launch()
            except BaseException as error:
                outcome["error"] = error
            else:
                try:
                    _forward_jvm_sigterm_to_python()
                except Exception:
                    _LOGGER.warning("Could not route JVM SIGTERM to Python", exc_info=True)
            finally:
                try:
                    _detach_current_thread_from_jvm()
                except Exception:
                    _LOGGER.warning("Could not detach the JVM start-up thread", exc_info=True)

        helper = threading.Thread(target=start, name="ghidra-mcp-jvm-start", daemon=True)
        helper.start()
        helper.join()
        if "error" in outcome:
            raise outcome["error"]
        # The rest of the call that started the JVM runs on this thread with a null
        # context class loader; restore it before returning (see ensure_context_class_loader).
        try:
            ensure_context_class_loader()
        except Exception:
            _LOGGER.warning("Could not set the context class loader", exc_info=True)
        active_obs = observability.get_active_observability()
        if active_obs is not None:
            try:
                active_obs.sync_jvm_perf_registry()
            except Exception:
                _LOGGER.debug("Could not sync JVM PerfRegistry enabled state", exc_info=True)
        return outcome["launcher"]

    def heap_max_mb(self) -> int | None:
        """JVM 的实际最大堆（MiB）；JVM 尚未启动时为 None。"""

        if self._launcher is None or self._launcher_class is None:
            return None
        from java.lang import Runtime

        return int(Runtime.getRuntime().maxMemory()) // 2**20

    @contextmanager
    def _phase_monitor(
        self,
        *,
        deadline: float,
        publish_monitor: Callable[[Any], None] | None,
        cancel_requested: Callable[[], bool] | None,
    ) -> Iterator[Any]:
        """为单个后处理阶段创建独立 TaskMonitor，绑定取消信号与剩余超时预算。"""

        remaining = (
            max(1, int(math.ceil(deadline - monotonic())))
            if self.analysis_timeout_seconds > 0
            else self.analysis_timeout_seconds
        )
        monitor = self.pyghidra.task_monitor(remaining)
        if publish_monitor is not None:
            publish_monitor(monitor)
        if cancel_requested is not None and cancel_requested():
            cancel = getattr(monitor, "cancel", None)
            if callable(cancel):
                cancel()
        try:
            yield monitor
        finally:
            cancel = getattr(monitor, "cancel", None)
            if callable(cancel):
                cancel()

    def analyze(
        self,
        program: Any,
        *,
        plan: AnalysisPlan | None = None,
        publish_monitor: Callable[[Any], None] | None = None,
        cancel_requested: Callable[[], bool] | None = None,
        mirror_bin_path: Path | None = None,
        xref_cache_path: Path | None = None,
    ) -> str:
        """按计划运行自动分析（或单个分析器）并返回 Ghidra 分析日志（可能为空）。"""

        self.ensure_started()
        deadline = monotonic() + self.analysis_timeout_seconds

        def _should_continue() -> bool:
            if cancel_requested is not None and cancel_requested():
                return False
            if self.analysis_timeout_seconds > 0 and monotonic() >= deadline:
                return False
            return True

        if plan is not None and plan.only is not None:
            only = plan.only

            def work(monitor: Any) -> str:
                try:
                    return analyzers.run_analyzer(
                        program,
                        only,
                        None,
                        monitor,
                        after=(
                            analyzers.mark_objc_messages_resolved
                            if only == analyzers.OBJC_MESSAGE_ANALYZER
                            else None
                        ),
                    )
                finally:
                    monitor.cancel()  # 释放 PyGhidraTaskMonitor 的超时计时器
        else:
            if plan is not None:
                analyzers.apply_plan(program, plan)

            def work(monitor: Any) -> str:
                is_fast_like = plan is not None and plan.profile in ("fast", "turbo")
                if is_fast_like or plan is None or plan.only is None:
                    premark = getattr(analyzers, "run_fast_premark_noreturn", None)
                    if callable(premark):
                        try:
                            premark(program, monitor)
                        except Exception:
                            _LOGGER.warning(
                                "FastFlowHelper premarkNoReturn 失败，继续分析", exc_info=True
                            )
                result = self.pyghidra.analyze(program, monitor=monitor)
                # PyGhidra 3.2.0 在 analyze() 正常结束时会调用 monitor.cancel() 释放超时计时器，
                # 因此不能再用 analyze 阶段的 monitor.isCancelled() 判断取消，而是按 cancel_requested
                # 与剩余 deadline 门控，并为每个后处理阶段创建独立 TaskMonitor。
                if is_fast_like and _should_continue():
                    threads = _parallel_scan_threads()
                    tail_calls = getattr(analyzers, "run_fast_tail_calls", None)
                    if callable(tail_calls):
                        with self._phase_monitor(
                            deadline=deadline,
                            publish_monitor=publish_monitor,
                            cancel_requested=cancel_requested,
                        ) as tail_monitor:
                            try:
                                try:
                                    tail_calls(program, tail_monitor, threads=threads)
                                except TypeError:
                                    tail_calls(program, tail_monitor)
                            except Exception:
                                _LOGGER.warning(
                                    "FastFlowHelper applyFastTailCalls 失败，继续分析",
                                    exc_info=True,
                                )
                    if _should_continue() and _is_aarch64_program(program):
                        with self._phase_monitor(
                            deadline=deadline,
                            publish_monitor=publish_monitor,
                            cancel_requested=cancel_requested,
                        ) as xref_monitor:
                            self._maybe_build_parallel_const_refs(
                                program,
                                xref_monitor,
                                threads=threads,
                                mirror_bin_path=mirror_bin_path,
                                xref_cache_path=xref_cache_path,
                            )
                return result

        if plan is None or plan.runs_swift_demangler:
            with analyzers.swift_symbols_preloaded(program) as notes:
                log = self._monitored(work, publish_monitor, cancel_requested, deadline=deadline)
            log = "\n".join([log, *notes]) if log else "\n".join(notes)
        else:
            log = self._monitored(work, publish_monitor, cancel_requested, deadline=deadline)
        if plan is not None:
            analyzers.record_plan(program, plan)
            if (
                plan.only is None
                and plan.profile in ("fast", "turbo")
                and _should_continue()
                and _is_aarch64_program(program)
                and _is_macho_program(program)
            ):
                try:
                    is_objc_pending = (
                        analyzers.read_state(program).get("objc_messages")
                        == analyzers.OBJC_PENDING
                    )
                except Exception:
                    is_objc_pending = False
                if is_objc_pending:
                    self._maybe_run_parallel_objc_resolver(
                        program,
                        threads=_parallel_scan_threads(),
                        publish_monitor=publish_monitor,
                        cancel_requested=cancel_requested,
                        deadline=deadline,
                    )
        return log

    def _maybe_run_parallel_objc_resolver(
        self,
        program: Any,
        *,
        threads: int,
        publish_monitor: Callable[[Any], None] | None = None,
        cancel_requested: Callable[[], bool] | None = None,
        deadline: float | None = None,
    ) -> bool:
        """fast/turbo 档位结束时对 ARM64 Mach-O 并行解析 ObjC 消息并标记为 resolved，释放后续并发反编译读锁。"""

        resolve_fn = getattr(analyzers, "run_parallel_objc_resolver", None)
        if not callable(resolve_fn):
            return False
        effective_deadline = (
            monotonic() + self.analysis_timeout_seconds if deadline is None else deadline
        )
        with self._phase_monitor(
            deadline=effective_deadline,
            publish_monitor=publish_monitor,
            cancel_requested=cancel_requested,
        ) as monitor:
            try:
                with program_transaction(program, "Resolve Objective-C messages (parallel)"):
                    stats = resolve_fn(program, threads, monitor)
                    is_cancelled = getattr(monitor, "isCancelled", None)
                    cancelled = (callable(is_cancelled) and bool(is_cancelled())) or (
                        cancel_requested is not None and cancel_requested()
                    )
                    if stats is not None and not cancelled:
                        scanned_functions = int(stats.get("scanned_functions", 0))
                        applicable = stats.get("applicable")
                        if scanned_functions > 0 or applicable is False:
                            analyzers.mark_objc_messages_resolved(program)
                            _LOGGER.info(
                                "Arm64ObjcParallelResolver 完成：解析 %d 处消息调用（扫描 %d 个函数，applicable=%s）",
                                int(stats.get("resolved_calls", 0)),
                                scanned_functions,
                                applicable,
                            )
                            return True
                        _LOGGER.info(
                            "Arm64ObjcParallelResolver 未覆盖任何函数（scanned_functions=%d，applicable=%s），保留按需 ObjC 解析状态",
                            scanned_functions,
                            applicable,
                        )
                        return False
            except Exception:
                _LOGGER.warning(
                    "Arm64ObjcParallelResolver 执行失败，保留按需 ObjC 解析状态", exc_info=True
                )
        return False

    def run_analyzer_on(
        self,
        program: Any,
        name: str,
        body: Any,
        *,
        timeout_seconds: int,
        persist: Callable[[], None] | None = None,
        after: Callable[[Any], None] | None = None,
    ) -> str:
        """同步在给定地址集上运行一个分析器（调用方已持有该程序的回合）。"""

        self.ensure_started()
        monitor = self.pyghidra.task_monitor(timeout_seconds)
        try:
            return analyzers.run_analyzer(
                program, name, body, monitor, persist=persist, after=after
            )
        finally:
            monitor.cancel()

    def _resolve_objc_messages_status(
        self,
        program: Any,
        function: Any,
        *,
        timeout_seconds: int,
        persist: Callable[[], None] | None = None,
    ) -> tuple[bool, bool]:
        """反编译前按需解析一个函数的 Objective-C 消息；返回 (是否已解析, 是否因异常/超时失败)。"""

        self.ensure_started()
        monitor = self.pyghidra.task_monitor(timeout_seconds)
        try:
            return (
                analyzers.resolve_objc_messages(program, function, monitor, persist=persist),
                False,
            )
        except Exception:
            entry = function.getEntryPoint() if hasattr(function, "getEntryPoint") else function
            _LOGGER.warning(
                "按需解析函数 %s 的 Objective-C 消息失败，继续反编译",
                entry,
                exc_info=True,
            )
            return False, True
        finally:
            monitor.cancel()

    def resolve_objc_messages(
        self,
        program: Any,
        function: Any,
        *,
        timeout_seconds: int,
        persist: Callable[[], None] | None = None,
    ) -> bool:
        """反编译前按需解析一个函数的 Objective-C 消息；失败不影响反编译，返回是否已解析。"""

        resolved, _ = self._resolve_objc_messages_status(
            program, function, timeout_seconds=timeout_seconds, persist=persist
        )
        return resolved

    def _monitored(
        self,
        work: Callable[[Any], str],
        publish_monitor: Callable[[Any], None] | None,
        cancel_requested: Callable[[], bool] | None,
        *,
        deadline: float | None = None,
    ) -> str:
        effective_deadline = (
            monotonic() + self.analysis_timeout_seconds if deadline is None else deadline
        )
        monitor = self.pyghidra.task_monitor(self.analysis_timeout_seconds)
        if publish_monitor is not None:
            publish_monitor(monitor)
        elif cancel_requested is not None and cancel_requested():
            monitor.cancel()
        try:
            log = work(monitor)
        except BaseException:
            if cancel_requested is not None and cancel_requested():
                raise AnalysisCancelled("自动分析已由客户端取消") from None
            if monitor.isCancelled() and monotonic() >= effective_deadline:
                raise TimeoutError(
                    f"Ghidra 自动分析超过 {self.analysis_timeout_seconds} 秒"
                ) from None
            raise
        if cancel_requested is not None and cancel_requested():
            raise AnalysisCancelled("自动分析已由客户端取消")
        if monitor.isCancelled() and monotonic() >= effective_deadline:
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
        project_path = self._existing_program_path(project, program_name)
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
                if options.base_address is not None:
                    builder = builder.addLoaderArg(_RAW_BINARY_BASE_ARG, options.base_address)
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

    def existing_project_context(
        self,
        *,
        project_location: Path,
        project_name: str,
    ) -> Any:
        """直接打开已有 Ghidra 项目中的主程序，不依赖原始二进制文件路径。"""

        test_factory = getattr(self.pyghidra, "_existing_project_context_factory", None)
        if test_factory is not None:
            return test_factory(project_location=project_location, project_name=project_name)
        return self._open_existing_project_context(
            project_location=project_location,
            project_name=project_name,
        )

    @contextmanager
    def _open_existing_project_context(
        self,
        *,
        project_location: Path,
        project_name: str,
    ) -> Iterator[Any]:
        project = self.pyghidra.open_project(project_location, project_name, create=False)
        project_path = self._existing_program_path(project, project_name)
        try:
            existing_context = self.pyghidra.program_context(project, project_path)
            program = existing_context.__enter__()
            try:
                yield self._flat_api(program)
            except BaseException:
                if not existing_context.__exit__(*sys.exc_info()):
                    raise
            else:
                existing_context.__exit__(None, None, None)
        finally:
            project.close()

    @staticmethod
    def _existing_program_path(project: Any, program_name: str) -> str:
        """项目按内容建立，优先命中同名程序，其次命中单程序或多 DEX APK 的主程序（如 classes.dex）。"""

        files = list(project.getProjectData().getRootFolder().getFiles())
        names = [str(file.getName()) for file in files]
        if program_name in names or not names:
            return f"/{program_name}"
        if len(names) == 1:
            return f"/{names[0]}"
        if "classes.dex" in names:
            return "/classes.dex"

        def _sort_key(domain_file: Any) -> tuple[bool, int, str]:
            name = str(domain_file.getName())
            get_meta = getattr(domain_file, "getMetadata", None)
            meta = get_meta() if callable(get_meta) else None
            analysed = False
            if isinstance(meta, dict):
                analysed = (
                    str(meta.get("Analyzed", "")).lower() == "true"
                    or str(meta.get("# of Functions", "0")) not in {"0", ""}
                )
            return (not analysed, len(name), name)

        chosen = sorted(files, key=_sort_key)[0]
        return f"/{chosen.getName()}"

    def _flat_api(self, program: Any) -> Any:
        from ghidra.program.flatapi import FlatProgramAPI

        return FlatProgramAPI(program)

    def load_specs(self, binary: Path, fat_slice: FatSlice | None) -> list[dict[str, object]]:
        """Ghidra 加载器服务为这些字节（或胖二进制的一个切片）给出的全部加载规格，首选的在前。

        每行的 loader 是加载器类的简单名，可原样交给 program_open 的 loader；loader_name 是显示名。
        """

        self.ensure_started()
        test_factory = getattr(self.pyghidra, "_load_specs_factory", None)
        if test_factory is not None:
            return test_factory(binary, fat_slice)
        from ghidra.app.util.opinion import LoaderService

        if fat_slice is None:
            provider, close = self._open_file_provider(binary)
        else:
            provider, close = self._open_slice_provider(binary, fat_slice.offset, fat_slice.size)
        try:
            rows: list[dict[str, object]] = []
            for entry in LoaderService.getAllSupportedLoadSpecs(provider).entrySet():
                loader = entry.getKey()
                for spec in entry.getValue():
                    pair = spec.getLanguageCompilerSpec()
                    rows.append(
                        {
                            "loader": str(loader.getClass().getSimpleName()),
                            "loader_name": str(loader.getName()),
                            "language_id": None if pair is None else str(pair.getLanguageID()),
                            "compiler_spec_id": (
                                None if pair is None else str(pair.getCompilerSpecID())
                            ),
                            "preferred": bool(spec.isPreferred()),
                            "image_base": f"0x{int(spec.getDesiredImageBase()) & (2**64 - 1):x}",
                        }
                    )
        finally:
            close()
        # LoaderMap 按加载器层级排序；稳定排序只把首选规格提到前面。
        return sorted(rows, key=lambda row: not row["preferred"])

    def _open_file_provider(self, binary: Path) -> tuple[Any, Callable[[], None]]:
        from ghidra.app.util.bin import FileByteProvider
        from ghidra.formats.gfilesystem import FileSystemService
        from java.io import File
        from java.nio.file import AccessMode

        file = File(str(binary))
        provider = FileByteProvider(
            file, FileSystemService.getInstance().getLocalFSRL(file), AccessMode.READ
        )
        return provider, provider.close

    def _open_slice_provider(
        self, binary: Path, offset: int, size: int
    ) -> tuple[Any, Callable[[], None]]:
        """把胖二进制中的一个切片包装成 ByteProvider；返回提供者与关闭函数。"""

        from ghidra.app.util.bin import ByteProviderWrapper

        base, _ = self._open_file_provider(binary)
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


def file_sha256(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _content_project_name(content_sha256: str, import_identity: str = "") -> str:
    """项目身份 = 字节内容 + 导入选项，与文件路径无关：同样的字节再次上传复用同一个项目。"""

    if not import_identity:
        return content_sha256[:24]
    return f"{content_sha256[:24]}-{sha256(import_identity.encode('utf-8')).hexdigest()[:8]}"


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


class _CachedObjcMetadata:
    """只读缓存代理：屏蔽调用方的 close()，把底层 Objc2TypeMetadata 的释放延迟到程序关闭或失效。"""

    __slots__ = ("_inner",)

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def close(self) -> None:
        return None

    def close_underlying(self) -> None:
        close = getattr(self._inner, "close", None)
        if callable(close):
            close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class ProgramWorkspace:
    def __init__(
        self,
        runtime: GhidraRuntime,
        *,
        project_location: Path | None = None,
        input_root: Path | None = None,
        prewarm_hook: Callable[[str], None] | None = None,
        prewarm_cancel_hook: Callable[[str], None] | None = None,
        close_hook: Callable[[str], None] | None = None,
        max_open_programs: int | None = None,
        program_idle_seconds: float | None = None,
        program_locks: ProgramLocks | None = None,
        is_analysis_active: Callable[[str], bool] | None = None,
        file_store: Any | None = None,
    ) -> None:
        self.runtime = runtime
        self.project_location = project_location.resolve() if project_location is not None else None
        self.input_root = input_root.resolve() if input_root is not None else None
        if self.project_location is not None:
            self.project_location.mkdir(parents=True, exist_ok=True)
        self._file_store: Any | None = file_store
        self._prewarm_hook = prewarm_hook
        self._prewarm_cancel_hook = prewarm_cancel_hook
        self._close_hook = close_hook
        self._programs: dict[str, _ProgramRecord] = {}
        self._explicitly_closed: set[str] = set()
        self._lock = RLock()
        # 同一内容的并发打开按项目串行；不同项目的导入互不阻塞。
        self._project_locks = ProgramLocks()
        self._cache_limits = CacheLimits.from_env()
        self._max_open_programs = max(
            0,
            self._cache_limits.max_open_programs
            if max_open_programs is None
            else int(max_open_programs),
        )
        self._program_idle_seconds = max(
            0.0,
            float(
                self._cache_limits.program_idle_seconds
                if program_idle_seconds is None
                else program_idle_seconds
            ),
        )
        self._eviction_program_locks: ProgramLocks | None = program_locks
        self._is_analysis_active: Callable[[str], bool] | None = is_analysis_active
        self._program_evictions = 0
        self._program_reaper_stop = threading.Event()
        self._program_reaper: threading.Thread | None = None
        self._decompiler_pool = GlobalDecompilerPool(
            max_total=self._cache_limits.decompiler_pool_max,
            idle_seconds=self._cache_limits.decompiler_idle_seconds,
            max_uses=self._cache_limits.decompiler_max_uses,
        )
        self._decompiler_pool.start_reaper()
        if self._program_idle_seconds > 0:
            self._start_program_reaper()
        self._artifact_cache = BoundedArtifactCache(
            max_bytes=self._cache_limits.artifact_cache_max_mb * 1024 * 1024,
            idle_seconds=self._cache_limits.artifact_idle_seconds,
        )
        self.disk_cache_budget = DiskCacheBudget(
            self.project_location,
            max_bytes=self._cache_limits.disk_index_max_gb * 1024 * 1024 * 1024,
            min_free_bytes=self._cache_limits.disk_min_free_gb * 1024 * 1024 * 1024,
        )
        # 按 program_id 缓存只读 Objc2TypeMetadata / mmap 内存镜像与按需 ObjC 纯 Python 状态表，
        # 并配 per-program singleflight 锁防止并发只读请求冷启动惊群。
        self._objc_metadata_cache: dict[str, _CachedObjcMetadata] = {}
        self._memory_mirrors: dict[str, memory_cache.MemoryMirror] = {}
        self._objc_resolve_skipped: set[str] = set()
        self._objc_pending_programs: set[str] = set()
        self._objc_resolved_entries: dict[str, set[str]] = {}
        self._seed_catalogs: dict[str, Any] = {}
        self._program_analysis_profiles: dict[str, str | None] = {}
        self._materialized_seed_entries: dict[str, set[int]] = {}
        self._objc_build_locks: dict[str, RLock] = {}
        self._strings_build_locks: dict[str, RLock] = {}
        self._artifact_build_locks: tuple[RLock, ...] = tuple(RLock() for _ in range(64))
        self._objc_resolve_locks: dict[str, RLock] = {}
        self._search_index_locks: dict[str, RLock] = {}
        self._memory_mirror_locks: dict[str, RLock] = {}
        set_resolver = getattr(self.runtime, "set_program_cache_paths_resolver", None)
        if callable(set_resolver):
            set_resolver(self._resolve_cache_paths_for_program)
        set_materializer = getattr(self.runtime, "set_memory_mirror_materializer", None)
        if callable(set_materializer):
            set_materializer(self._materialize_memory_mirror_for_program)

    def set_prewarm_hooks(
        self,
        *,
        prewarm_hook: Callable[[str], None] | None = None,
        cancel_hook: Callable[[str], None] | None = None,
    ) -> None:
        self._prewarm_hook = prewarm_hook
        self._prewarm_cancel_hook = cancel_hook

    def set_close_hook(self, close_hook: Callable[[str], None] | None) -> None:
        self._close_hook = close_hook

    def set_eviction_guards(
        self,
        *,
        program_locks: ProgramLocks | None = None,
        is_analysis_active: Callable[[str], bool] | None = None,
    ) -> None:
        """注入并发锁与活跃分析判断，防止内存驱逐打断正在读写或分析中的程序。"""

        self._eviction_program_locks = program_locks
        self._is_analysis_active = is_analysis_active

    def sweep_stale_project_locks(self) -> int:
        """在确认持有 StorageRootLock 后清理 project_location 下遗留的 Ghidra *.lock / *.lock~ 文件。"""

        if self.project_location is None or not self.project_location.is_dir():
            return 0
        with self._lock:
            open_projects = {
                record.project_key[1]
                for record in self._programs.values()
                if record.project_key[0] == str(self.project_location)
            }
        removed = 0
        for pattern, suffix in (("*.lock", ".lock"), ("*.lock~", ".lock~")):
            for candidate in self.project_location.glob(pattern):
                name = candidate.name
                # 严禁删除 .ghidra-mcp.lock 等隐藏服务锁文件。
                if name.startswith(".") or not candidate.is_file():
                    continue
                project_name = name[: -len(suffix)]
                if project_name in open_projects:
                    continue
                try:
                    candidate.unlink(missing_ok=True)
                    removed += 1
                except OSError:
                    _LOGGER.warning("清理遗留项目锁文件 %s 失败", name, exc_info=True)
        if removed:
            _LOGGER.info("启动清理：已移除 %d 个遗留 Ghidra 项目锁文件", removed)
        return removed

    def _start_program_reaper(self, *, interval_seconds: float | None = None) -> None:
        with self._lock:
            if self._program_reaper is not None and self._program_reaper.is_alive():
                return
            self._program_reaper_stop.clear()
            interval = (
                min(60.0, max(5.0, self._program_idle_seconds / 4.0))
                if interval_seconds is None
                else max(0.05, float(interval_seconds))
            )

            def _loop() -> None:
                while not self._program_reaper_stop.wait(interval):
                    try:
                        self.reap_idle_programs()
                    except Exception:
                        _LOGGER.warning("后台空闲程序回收扫描异常", exc_info=True)

            self._program_reaper = threading.Thread(
                target=_loop, name="ghidra-mcp-program-reaper", daemon=True
            )
            self._program_reaper.start()

    def _stop_program_reaper(self) -> None:
        stop_event = getattr(self, "_program_reaper_stop", None)
        if stop_event is not None:
            stop_event.set()

    def _is_program_busy_for_eviction(self, program_id: str) -> bool:
        locks = self._eviction_program_locks
        if locks is not None and locks.is_held(program_id):
            return True
        check_analysis = self._is_analysis_active
        if check_analysis is not None:
            try:
                if check_analysis(program_id):
                    return True
            except Exception:
                return True
        return False

    def _try_evict_program(self, program_id: str) -> bool:
        if self._is_program_busy_for_eviction(program_id):
            return False
        locks = self._eviction_program_locks
        if locks is not None:
            try:
                with locks.hold(program_id, timeout=0):
                    check_analysis = self._is_analysis_active
                    if check_analysis is not None and check_analysis(program_id):
                        return False
                    self.close(program_id, evict=True)
            except TimeoutError:
                return False
        else:
            self.close(program_id, evict=True)
        with self._lock:
            self._program_evictions += 1
        _LOGGER.info("内存治理：已驱逐空闲/LRU 程序会话 %s（下次访问将自动恢复）", program_id)
        return True

    def evict_lru_programs(self, *, reserve: int = 0) -> int:
        """按 LRU 驱逐超出 max_open_programs 配额的空闲未锁定程序；不写入 _explicitly_closed。"""

        if self._max_open_programs <= 0:
            return 0
        with self._lock:
            candidates = sorted(
                ((record.last_used, pid) for pid, record in self._programs.items()),
                key=lambda item: item[0],
            )
        needed = len(candidates) + max(0, int(reserve)) - self._max_open_programs
        if needed <= 0:
            return 0
        evicted = 0
        for _last_used, pid in candidates:
            if evicted >= needed:
                break
            try:
                if self._try_evict_program(pid):
                    evicted += 1
            except WorkspaceError:
                continue
            except Exception:
                _LOGGER.warning("LRU 驱逐程序会话 %s 失败", pid, exc_info=True)
        return evicted

    def reap_idle_programs(self, *, now: float | None = None) -> int:
        """驱逐超过 program_idle_seconds 未访问且未锁定/未分析的程序会话。"""

        if self._program_idle_seconds <= 0:
            return 0
        ts = monotonic() if now is None else now
        cutoff = ts - self._program_idle_seconds
        with self._lock:
            candidates = sorted(
                (
                    (record.last_used, pid)
                    for pid, record in self._programs.items()
                    if record.last_used <= cutoff
                ),
                key=lambda item: item[0],
            )
        evicted = 0
        for _last_used, pid in candidates:
            with self._lock:
                record = self._programs.get(pid)
                if record is None or record.last_used > cutoff:
                    continue
            try:
                if self._try_evict_program(pid):
                    evicted += 1
            except WorkspaceError:
                continue
            except Exception:
                _LOGGER.warning("空闲回收程序会话 %s 失败", pid, exc_info=True)
        return evicted

    def _enter_context_with_lock_retry(
        self,
        context_factory: Callable[[], Any],
        *,
        project_location: Path | None,
        project_name: str,
        project_key: tuple[str, str],
    ) -> tuple[Any, Any]:
        """在持有 _project_locks 下进入项目上下文；遇陈旧 LockException 且确认未在本进程打开时清理并重试一次。"""

        context = context_factory()
        try:
            return context, context.__enter__()
        except Exception as error:
            if not _is_project_lock_exception(error) or project_location is None:
                raise
            with self._lock:
                still_open = any(
                    record.project_key == project_key for record in self._programs.values()
                )
            if still_open:
                raise
            removed = _unlink_project_lock_files(project_location, project_name)
            _LOGGER.warning(
                "打开项目 %s 遇到 LockException，已清理 %d 个遗留锁文件并重试一次",
                project_name,
                removed,
            )
            retry_context = context_factory()
            return retry_context, retry_context.__enter__()

    def _invoke_close_hook(self, program_id: str) -> None:
        hook = getattr(self, "_close_hook", None)
        if callable(hook):
            try:
                hook(program_id)
            except Exception:
                _LOGGER.warning("执行程序 %s 关闭回调失败", program_id, exc_info=True)
        triage_plugin = getattr(self, "_triage_plugin", None)
        clear_program = getattr(triage_plugin, "clear_program", None)
        if callable(clear_program):
            try:
                clear_program(program_id)
            except Exception:
                _LOGGER.warning("清理程序 %s 的 triage_plugin 状态失败", program_id, exc_info=True)

    @staticmethod
    def _is_program_analyzed(program: Any) -> bool:
        if program is None or not hasattr(program, "getOptions"):
            return False
        try:
            return analyzers.read_state(program)["analysis_profile"] is not None
        except Exception:
            return False

    def _invoke_prewarm(self, program_id: str) -> None:
        hook = self._prewarm_hook
        if hook is None:
            return
        try:
            hook(program_id)
        except Exception:
            _LOGGER.warning("触发程序 %s 后台预热失败", program_id, exc_info=True)

    def _invoke_prewarm_cancel(self, program_id: str) -> None:
        hook = self._prewarm_cancel_hook
        if hook is None:
            return
        try:
            hook(program_id)
        except Exception:
            _LOGGER.warning("取消程序 %s 后台预热失败", program_id, exc_info=True)

    def cancel_prewarm(self, program_id: str) -> None:
        """立即取消某程序的后台预热任务（如在提交分析任务前）。"""

        self._invoke_prewarm_cancel(program_id)

    def _find_program_record(self, program: Any) -> tuple[str, _ProgramRecord] | None:
        """在全局会话锁外通过快照比对查找 Program 对应的会话，避免持锁调用 JNI getCurrentProgram()。"""

        with self._lock:
            records = list(self._programs.items())
        for program_id, record in records:
            get_program = getattr(record.api, "getCurrentProgram", None)
            if callable(get_program):
                current = get_program()
                if current is program or current == program:
                    return program_id, record
        return None

    def _resolve_cache_paths_for_program(self, program: Any) -> tuple[Path | None, Path | None]:
        found = self._find_program_record(program)
        if found is not None:
            program_id, _record = found
            return self.memory_mirror_path(program_id), self.xref_cache_path(program_id)
        return None, None

    def _materialize_memory_mirror_for_program(self, program: Any) -> bool:
        found = self._find_program_record(program)
        if found is None:
            return False
        target_id, record = found
        target_api = record.api
        get_memory = getattr(program, "getMemory", None)
        if not callable(get_memory):
            return False
        memory = get_memory()
        if memory is None:
            return False
        blocks = [
            blk for blk in memory.getBlocks() if blk.isInitialized() and int(blk.getSize()) > 0
        ]
        if not blocks:
            return False
        bytes_api = (
            _ValidatingBytesAdapter(target_api)
            if callable(getattr(target_api, "getBytes", None))
            else target_api
        )
        mirror = self.get_memory_mirror(target_id, bytes_api, blocks, _unsigned_bytes)
        return mirror is not None

    def open(self, binary_path: Path, **options: Any) -> str:
        return self.open_program(binary_path, **options).program_id

    def open_program(
        self,
        binary_path: Path,
        *,
        project_location: Path | None = None,
        analyze: bool = True,
        extra_root: Path | None = None,
        import_options: ImportOptions | None = None,
        content_sha256: str | None = None,
        client_name: str | None = None,
        source: dict[str, object] | None = None,
    ) -> OpenedProgram:
        """打开程序；同一内容与导入选项的项目已在本服务打开时返回既有会话（reused=True）。

        client_name 是客户端对该输入的称呼（例如 file_id）；缺省为 binary_path 本身。
        找不到输入时错误只回显它，不回显服务端的存储路径。source 是会话来源，
        由 program_list 与 program_info 原样返回；复用既有会话时保留首次打开时的来源。
        """

        binary = binary_path.resolve()
        if self.input_root is not None:
            allowed = [self.input_root]
            if extra_root is not None:
                allowed.append(extra_root.resolve())
            if not any(binary.is_relative_to(root) for root in allowed):
                # The resolved path and the input root are host paths: log them, and echo back
                # only the path exactly as the client supplied it.
                _LOGGER.warning("输入路径 %s 超出允许的输入根目录 %s", binary, self.input_root)
                raise WorkspaceError("输入路径超出允许的输入根目录（GHIDRA_MCP_INPUT_ROOT）")
        if not binary.is_file():
            _LOGGER.warning("输入二进制不存在：%s", binary)
            shown = binary_path if client_name is None else client_name
            raise WorkspaceError(f"输入二进制不存在：{shown}")
        resolved = _resolve_import_options(binary, import_options)
        project_name = _content_project_name(
            content_sha256 or file_sha256(binary), "" if resolved is None else resolved.identity()
        )
        effective_location = (
            project_location.resolve() if project_location is not None else self.project_location
        )
        project_key = (str(effective_location), project_name)
        with self._lock:
            existing_fast = next(
                (
                    (program_id, record)
                    for program_id, record in self._programs.items()
                    if record.project_key == project_key
                ),
                None,
            )
            if existing_fast is not None:
                existing_fast[1].last_used = monotonic()
                return OpenedProgram(existing_fast[0], True)
        if self._max_open_programs > 0:
            self.evict_lru_programs(reserve=1)
        with self._project_locks.hold("/".join(project_key)):
            with self._lock:
                existing_entry = next(
                    (
                        (program_id, record)
                        for program_id, record in self._programs.items()
                        if record.project_key == project_key
                    ),
                    None,
                )
                if existing_entry is not None:
                    existing_entry[1].last_used = monotonic()
                    return OpenedProgram(existing_entry[0], True)
            self.runtime.ensure_started()
            context, api = self._enter_context_with_lock_retry(
                lambda: self.runtime.program_context(
                    binary,
                    project_location=effective_location,
                    project_name=project_name,
                    analyze=analyze,
                    import_options=resolved,
                ),
                project_location=effective_location,
                project_name=project_name,
                project_key=project_key,
            )
            try:
                if analyze:
                    self.runtime.save(api)
            except BaseException:
                context.__exit__(*sys.exc_info())
                raise
            if effective_location is not None:
                candidate_id = sha256(project_name.encode("utf-8")).hexdigest()[:32]
                with self._lock:
                    if candidate_id in self._programs:
                        candidate_id = sha256(
                            f"{effective_location}:{project_name}".encode("utf-8")
                        ).hexdigest()[:32]
                program_id = candidate_id
            else:
                program_id = uuid4().hex
            session_source = source if source is not None else {"binary_path": str(binary_path)}
            session_fat_arch = None if resolved is None else resolved.fat_arch
            get_program = getattr(api, "getCurrentProgram", None)
            current_program = get_program() if callable(get_program) else None
            session_name = self._derive_program_name(
                _extract_program_name(current_program),
                session_source,
                project_name,
                binary_path=binary,
            )
            with self._lock:
                self._programs[program_id] = _ProgramRecord(
                    binary,
                    context,
                    api,
                    project_key,
                    session_fat_arch,
                    session_source,
                    name=session_name,
                )
                self._explicitly_closed.discard(program_id)
            should_prewarm = bool(analyze)
            if current_program is not None:
                self._refresh_objc_pending_state(program_id, current_program)
                try:
                    self._materialize_memory_mirror_for_program(current_program)
                except Exception:
                    _LOGGER.debug("open 阶段预落盘 .mcp_mem.bin 失败（非致命）", exc_info=True)
                if not should_prewarm:
                    should_prewarm = self._is_program_analyzed(current_program)
            try:
                self._extract_or_load_seed_catalog(program_id, binary)
            except Exception:
                _LOGGER.debug("open 阶段预提取 .mcp_seeds.json 失败（非致命）", exc_info=True)
            if effective_location is not None:
                self._write_session_manifest(
                    effective_location,
                    project_name,
                    program_id=program_id,
                    source=session_source,
                    fat_arch=session_fat_arch,
                    name=session_name,
                )
            if should_prewarm:
                self._invoke_prewarm(program_id)
        return OpenedProgram(program_id, False)

    def _restorable_manifest_ids(self) -> list[str]:
        if self.project_location is None or not self.project_location.is_dir():
            return []
        ids: list[str] = []
        for manifest in sorted(self.project_location.glob("*.mcp_session.json")):
            try:
                data = json.loads(manifest.read_text(encoding="utf-8"))
            except Exception:
                continue
            pid = data.get("program_id")
            project_name = data.get("project_name")
            if (
                not isinstance(pid, str)
                or not pid
                or not isinstance(project_name, str)
                or not project_name
                or project_name in {".", ".."}
                or Path(project_name).name != project_name
            ):
                continue
            if not (self.project_location / f"{project_name}.gpr").is_file():
                continue
            ids.append(pid)
        return ids

    def resolve_program_id(self, program_id: str, *, include_restorable: bool = True) -> str:
        """解析完整 program_id 或 >=8 位小写十六进制无歧义前缀。"""

        if not isinstance(program_id, str) or not program_id:
            return program_id
        with self._lock:
            if program_id in self._programs:
                return program_id
            open_ids = tuple(self._programs)
        if _PROGRAM_ID_PREFIX.fullmatch(program_id) is None:
            return program_id
        candidates: set[str] = {pid for pid in open_ids if pid.startswith(program_id)}
        if include_restorable:
            for pid in self._restorable_manifest_ids():
                if pid.startswith(program_id):
                    candidates.add(pid)
        matches = sorted(candidates)
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            shown = _format_ambiguous_program_ids(matches, program_id)
            raise WorkspaceError(
                f"program_id 前缀 {program_id!r} 存在歧义，匹配到多个程序：{shown}；"
                "请提供更长的前缀或完整 32 位 program_id"
            )
        return program_id

    def _resolve_open_id(self, program_id: str) -> str:
        return self.resolve_program_id(program_id, include_restorable=False)

    def _find_manifest_entry(self, program_id: str) -> tuple[str, Path] | None:
        if self.project_location is None or not self.project_location.is_dir():
            return None
        for manifest in sorted(self.project_location.glob("*.mcp_session.json")):
            try:
                data = json.loads(manifest.read_text(encoding="utf-8"))
            except Exception:
                continue
            if data.get("program_id") != program_id:
                continue
            project_name = data.get("project_name")
            if (
                not isinstance(project_name, str)
                or not project_name
                or project_name in {".", ".."}
                or project_name.startswith(".")
                or Path(project_name).name != project_name
            ):
                continue
            return project_name, manifest
        return None

    def _find_restorable_manifest(
        self, program_id: str
    ) -> tuple[str, dict[str, object] | None, str | None, str | None] | None:
        if self.project_location is None or not self.project_location.is_dir():
            return None
        for manifest in sorted(self.project_location.glob("*.mcp_session.json")):
            try:
                data = json.loads(manifest.read_text(encoding="utf-8"))
            except Exception:
                continue
            if data.get("program_id") != program_id:
                continue
            project_name = data.get("project_name")
            if (
                not isinstance(project_name, str)
                or not project_name
                or project_name in {".", ".."}
                or Path(project_name).name != project_name
            ):
                continue
            if not (self.project_location / f"{project_name}.gpr").is_file():
                continue
            src = data.get("source") if isinstance(data.get("source"), dict) else None
            fat_arch = data.get("fat_arch") if isinstance(data.get("fat_arch"), str) else None
            raw_name = data.get("name")
            manifest_name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None
            return project_name, src, fat_arch, manifest_name
        return None

    def _restore_from_manifest(
        self,
        program_id: str,
        *,
        allow_explicitly_closed: bool,
    ) -> OpenedProgram:
        resolved_id = self.resolve_program_id(program_id, include_restorable=True)
        with self._lock:
            existing_rec = self._programs.get(resolved_id)
            if existing_rec is not None:
                existing_rec.last_used = monotonic()
                return OpenedProgram(resolved_id, True)
            if not allow_explicitly_closed and resolved_id in self._explicitly_closed:
                raise WorkspaceError(f"程序会话不存在：{program_id}")
        found = self._find_restorable_manifest(resolved_id)
        if found is None or self.project_location is None:
            raise WorkspaceError(f"可恢复的程序会话不存在：{program_id}")
        project_name, source, fat_arch, manifest_name = found
        project_key = (str(self.project_location), project_name)
        if self._max_open_programs > 0:
            self.evict_lru_programs(reserve=1)
        with self._project_locks.hold("/".join(project_key)):
            with self._lock:
                existing_rec = self._programs.get(resolved_id)
                if existing_rec is not None:
                    existing_rec.last_used = monotonic()
                    return OpenedProgram(resolved_id, True)
                if not allow_explicitly_closed and resolved_id in self._explicitly_closed:
                    raise WorkspaceError(f"程序会话不存在：{program_id}")
                existing_entry = next(
                    (
                        (existing_id, record)
                        for existing_id, record in self._programs.items()
                        if record.project_key == project_key
                    ),
                    None,
                )
                if existing_entry is not None:
                    existing_entry[1].last_used = monotonic()
                    return OpenedProgram(existing_entry[0], True)
            self.runtime.ensure_started()
            try:
                context, api = self._enter_context_with_lock_retry(
                    lambda: self.runtime.existing_project_context(
                        project_location=self.project_location,
                        project_name=project_name,
                    ),
                    project_location=self.project_location,
                    project_name=project_name,
                    project_key=project_key,
                )
            except FileNotFoundError as error:
                raise WorkspaceError(f"可恢复的程序会话不存在：{program_id}") from error
            get_program = getattr(api, "getCurrentProgram", None)
            current_program = get_program() if callable(get_program) else None
            restored_name = self._derive_program_name(
                _extract_program_name(current_program) or manifest_name,
                source,
                project_name,
            )
            with self._lock:
                self._programs[resolved_id] = _ProgramRecord(
                    None,
                    context,
                    api,
                    project_key,
                    fat_arch,
                    source,
                    name=restored_name,
                )
                self._explicitly_closed.discard(resolved_id)
            should_prewarm = False
            if current_program is not None:
                self._refresh_objc_pending_state(resolved_id, current_program)
                should_prewarm = self._is_program_analyzed(current_program)
            if should_prewarm:
                self._invoke_prewarm(resolved_id)
        return OpenedProgram(resolved_id, False)

    def restore_program(self, program_id: str) -> OpenedProgram:
        """从磁盘会话清单与 .gpr 项目直接恢复历史会话，不要求原始二进制仍存在于磁盘。"""

        return self._restore_from_manifest(program_id, allow_explicitly_closed=True)

    def _try_auto_reopen(self, program_id: str) -> bool:
        """当 program_id 不在内存会话表但磁盘存在可恢复清单时，透明自动恢复（analyze=False）。"""

        if self.project_location is None:
            return False
        resolved = self.resolve_program_id(program_id, include_restorable=True)
        try:
            opened = self._restore_from_manifest(resolved, allow_explicitly_closed=False)
        except WorkspaceError:
            return False
        except Exception:
            _LOGGER.warning("透明自动恢复程序会话 %s 失败", resolved, exc_info=True)
            return False
        if not opened.reused:
            _LOGGER.info("已从磁盘透明自动恢复程序会话：%s", resolved)
        return opened.program_id == resolved

    def set_file_store(self, file_store: Any | None) -> None:
        """注入可选 FileStore，用于为缺少 name 字段的旧版会话清单派生原始文件名。"""

        self._file_store = file_store

    def _derive_program_name(
        self,
        explicit_name: str | None,
        source: dict[str, object] | None,
        project_name: str,
        *,
        binary_path: Path | None = None,
    ) -> str:
        """为会话派生稳定的客户端可见程序名（不含宿主机绝对路径）。"""

        if isinstance(explicit_name, str) and explicit_name.strip():
            return explicit_name.strip()
        if isinstance(source, dict):
            member = source.get("member")
            if isinstance(member, str) and member.strip():
                base = PurePosixPath(member.strip()).name
                if base:
                    return base
            filename = source.get("filename")
            if isinstance(filename, str) and filename.strip():
                base = PurePosixPath(filename.strip()).name
                if base:
                    return base
            raw_binary = source.get("binary_path")
            if isinstance(raw_binary, str) and raw_binary.strip():
                base = Path(raw_binary.strip()).name
                if base:
                    return base
            file_id = source.get("file_id")
            if isinstance(file_id, str) and file_id.strip() and self._file_store is not None:
                try:
                    stored = self._file_store.get(file_id.strip())
                except Exception:
                    stored = None
                stored_name = getattr(stored, "name", None)
                if isinstance(stored_name, str) and stored_name.strip():
                    return stored_name.strip()
        if binary_path is not None and binary_path.name:
            return binary_path.name
        return project_name

    @staticmethod
    def _write_session_manifest(
        location: Path,
        project_name: str,
        *,
        program_id: str,
        source: dict[str, object] | None,
        fat_arch: str | None,
        name: str | None = None,
    ) -> None:
        """持久化不含宿主机路径的客户端可见会话清单，供重启后 program_list(include_restorable=True) 发现。"""

        safe_source = (
            {k: v for k, v in source.items() if k != "binary_path"}
            if isinstance(source, dict)
            else None
        )
        payload: dict[str, Any] = {
            "program_id": program_id,
            "project_name": project_name,
            "source": safe_source,
        }
        if isinstance(name, str) and name.strip():
            payload["name"] = name.strip()
        if fat_arch is not None:
            payload["fat_arch"] = fat_arch
        manifest = location / f"{project_name}.mcp_session.json"
        tmp_path: Path | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(
                dir=str(location), prefix=f".{project_name}.", suffix=".mcp_session.tmp"
            )
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, separators=(",", ":"))
            os.replace(tmp_path, manifest)
            tmp_path = None
        except OSError:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def get(self, program_id: str) -> Any:
        resolved_id = self.resolve_program_id(program_id, include_restorable=True)
        with self._lock:
            record = self._programs.get(resolved_id)
            if record is not None:
                record.last_used = monotonic()
                return record.api
            explicitly_closed = resolved_id in self._explicitly_closed
        if not explicitly_closed and self._try_auto_reopen(resolved_id):
            with self._lock:
                record = self._programs.get(resolved_id)
                if record is not None:
                    record.last_used = monotonic()
                    return record.api
        raise WorkspaceError(f"程序会话不存在：{program_id}")

    def contains(self, program_id: str) -> bool:
        """仅查询 Python 会话表，不触碰 Program 或其他 Ghidra API。"""

        with self._lock:
            if program_id in self._programs:
                return True
            if isinstance(program_id, str) and _PROGRAM_ID_PREFIX.fullmatch(program_id) is not None:
                return sum(1 for pid in self._programs if pid.startswith(program_id)) == 1
            return False

    def list_open(
        self, parent_file_id: str | None = None, *, include_restorable: bool = False
    ) -> list[dict[str, Any]]:
        """客户端可见的会话表：只含 program_id、来源 source 与胖二进制切片，不含服务端存储路径。

        parent_file_id 只保留从该压缩包成员打开的会话（source.file_id 等于它且 member 非空）。
        include_restorable=True 时额外附带磁盘上尚未打开但可经 program_open 复用的项目（state="restorable"）。
        """

        def _matches_parent(source: dict[str, object] | None) -> bool:
            if parent_file_id is None:
                return True
            return (
                source is not None
                and source.get("member") is not None
                and source.get("file_id") == parent_file_id
            )

        with self._lock:
            active_snapshots = [
                (
                    program_id,
                    record.name,
                    record.source,
                    record.project_key[1],
                    record.path,
                    record.fat_arch,
                )
                for program_id, record in self._programs.items()
                if _matches_parent(record.source)
            ]

        active_ids: set[str] = set()
        items: list[dict[str, Any]] = []
        for program_id, cached_name, source, project_name, binary_path, fat_arch in active_snapshots:
            active_ids.add(program_id)
            entry: dict[str, Any] = {
                "program_id": program_id,
                "name": self._derive_program_name(
                    cached_name,
                    source,
                    project_name,
                    binary_path=binary_path,
                ),
                "source": source,
            }
            if fat_arch is not None:
                entry["fat_arch"] = fat_arch
            if include_restorable:
                entry["state"] = "active"
            items.append(entry)

        if not include_restorable or self.project_location is None or not self.project_location.is_dir():
            return items

        for manifest in sorted(self.project_location.glob("*.mcp_session.json")):
            try:
                data = json.loads(manifest.read_text(encoding="utf-8"))
            except Exception:
                continue
            pid = data.get("program_id")
            project_name = data.get("project_name")
            if not isinstance(pid, str) or pid in active_ids or not isinstance(project_name, str):
                continue
            if not (self.project_location / f"{project_name}.gpr").is_file():
                continue
            src = data.get("source") if isinstance(data.get("source"), dict) else None
            if not _matches_parent(src):
                continue
            manifest_name = data.get("name") if isinstance(data.get("name"), str) else None
            restorable: dict[str, Any] = {
                "program_id": pid,
                "name": self._derive_program_name(manifest_name, src, project_name),
                "source": src,
                "state": "restorable",
            }
            if isinstance(data.get("fat_arch"), str):
                restorable["fat_arch"] = data["fat_arch"]
            items.append(restorable)
        return items

    def open_paths(self) -> set[str]:
        """已打开会话背后的服务端文件路径；仅供服务端内部判断文件是否在用，绝不返回给客户端。"""

        with self._lock:
            return {
                str(record.path) for record in self._programs.values() if record.path is not None
            }

    def source_of(self, program_id: str) -> dict[str, object] | None:
        resolved_id = self._resolve_open_id(program_id)
        with self._lock:
            try:
                return self._programs[resolved_id].source
            except KeyError as error:
                raise WorkspaceError(f"程序会话不存在：{program_id}") from error

    def describe(self, program_id: str) -> dict[str, object]:
        program_id = self.resolve_program_id(program_id, include_restorable=True)
        program = self.get(program_id).getCurrentProgram()
        options = program.getOptions("Program Information")
        program_options = {
            name: str(options.getValueAsString(name))
            for name in _PROGRAM_INFO_OPTIONS
            if options.contains(name)
        }
        created_with = program_options.get("Created With Ghidra Version")
        created_version = _parse_version(created_with) if created_with is not None else None
        get_function_manager = getattr(program, "getFunctionManager", None)
        function_manager = get_function_manager() if callable(get_function_manager) else None
        function_count = (
            int(function_manager.getFunctionCount()) if function_manager is not None else None
        )
        return {
            "program_id": program_id,
            "source": self.source_of(program_id),
            "name": str(program.getName()),
            "language": str(program.getLanguageID()),
            "compiler": str(program.getCompilerSpec().getCompilerSpecID()),
            "image_base": str(program.getImageBase()),
            "format": str(program.getExecutableFormat()),
            "min_address": str(program.getMinAddress()),
            "max_address": str(program.getMaxAddress()),
            "function_count": function_count,
            "source_languages": sorted(
                str(language.getIdAsString()) for language in program.getSourceLanguageIDs()
            ),
            "swift_demangler_available": swift_demangler.demangler_available(),
            "created_with_ghidra_version": created_with,
            "reanalysis_recommended": (
                created_version is not None and created_version < _MINIMUM_GHIDRA_VERSION
            ),
            "program_options": program_options,
            **analyzers.read_state(program),
            "jvm_max_heap_mb": self.runtime.heap_max_mb(),
        }

    def binary_size_bytes(self, program_id: str) -> int | None:
        """返回已打开程序对应二进制文件的字节大小；不可用时返回 None。"""

        program_id = self._resolve_open_id(program_id)
        with self._lock:
            record = self._programs.get(program_id)
        if record is None or record.path is None:
            return None
        try:
            return record.path.stat().st_size
        except OSError:
            return None

    def executable_code_bytes(self, program_id: str) -> int | None:
        """返回已打开程序可执行且已初始化内存块的总字节数；不可用时返回 None。"""

        program_id = self._resolve_open_id(program_id)
        with self._lock:
            record = self._programs.get(program_id)
        if record is None:
            return None
        get_program = getattr(record.api, "getCurrentProgram", None)
        if not callable(get_program):
            return None
        try:
            return analyzers.executable_code_bytes(get_program())
        except Exception:
            return None

    def close(self, program_id: str, *, evict: bool = False) -> None:
        resolved_id = self._resolve_open_id(program_id)
        with self._lock:
            try:
                project_key = self._programs[resolved_id].project_key
            except KeyError as error:
                raise WorkspaceError(f"程序会话不存在：{program_id}") from error
        # 与 open_program / _restore_from_manifest 共享同一项目锁，确保 project.close() 释放 .lock
        # 后才允许并发重开，根治关闭/打开竞态导致的 LockException。
        with self._project_locks.hold("/".join(project_key)):
            with self._lock:
                record = self._programs.get(resolved_id)
                if record is None:
                    if evict:
                        return
                    raise WorkspaceError(f"程序会话不存在：{program_id}")
            self._invoke_prewarm_cancel(resolved_id)
            # 调用方持有该程序的回合，保存与关闭期间不会有人并发使用它；会话表锁不跨越 Ghidra 调用。
            self._invalidate_objc_caches(resolved_id, refresh_objc_state=False)
            get_program = getattr(record.api, "getCurrentProgram", None)
            current = get_program() if callable(get_program) else None
            if getattr(current, "isChanged", lambda: True)():
                self.runtime.save(record.api)
            with self._lock:
                del self._programs[resolved_id]
                if not evict:
                    self._explicitly_closed.add(resolved_id)
                self._objc_pending_programs.discard(resolved_id)
                self._objc_resolved_entries.pop(resolved_id, None)
                self._seed_catalogs.pop(resolved_id, None)
                self._program_analysis_profiles.pop(resolved_id, None)
                self._materialized_seed_entries.pop(resolved_id, None)
            self._invoke_close_hook(resolved_id)
            record.context.__exit__(None, None, None)

    @staticmethod
    def _measure_path_bytes(target: Path) -> int:
        if target.is_symlink():
            return 0
        if target.is_dir():
            total = 0
            for root, _dirs, files in os.walk(target, followlinks=False):
                for name in files:
                    try:
                        total += os.lstat(os.path.join(root, name)).st_size
                    except OSError:
                        pass
            return total
        try:
            return target.stat().st_size
        except OSError:
            return 0

    def delete_program(self, program_id: str, force: bool = False) -> dict[str, Any]:
        """永久删除指定程序的 Ghidra 项目与全部磁盘 sidecar 缓存，不删除 FileStore 源二进制。"""

        from .tools.navigation import ToolInputError

        if not isinstance(program_id, str) or not program_id.strip():
            raise ToolInputError("program_id 不能为空字符串")
        normalized_id = program_id.strip()
        try:
            resolved_id = self.resolve_program_id(normalized_id, include_restorable=True)
        except WorkspaceError as error:
            raise ToolInputError(str(error)) from error

        with self._lock:
            record = self._programs.get(resolved_id)
        project_key: tuple[str, str] | None = record.project_key if record is not None else None
        if project_key is None:
            manifest_entry = self._find_manifest_entry(resolved_id)
            if manifest_entry is None or self.project_location is None:
                raise ToolInputError(f"程序会话不存在：{program_id}")
            project_name, _manifest = manifest_entry
            project_key = (str(self.project_location), project_name)

        check_analysis = self._is_analysis_active
        if check_analysis is not None:
            try:
                analysis_active = bool(check_analysis(resolved_id))
            except Exception:
                analysis_active = True
            if analysis_active:
                raise ToolInputError(
                    f"程序 {program_id} 正在进行自动分析，无法删除；"
                    "请先调用 analysis_cancel 取消分析并等待终态后再删除"
                )

        if record is not None:
            if not force:
                raise ToolInputError(
                    "程序会话仍处于打开状态，请先 program(action='close') 或传 force=True 强制删除"
                )
            self.close(resolved_id)

        location_text, project_name = project_key
        removed_paths: list[str] = []
        freed_bytes = 0

        with self._project_locks.hold("/".join(project_key)):
            if check_analysis is not None:
                try:
                    analysis_active = bool(check_analysis(resolved_id))
                except Exception:
                    analysis_active = True
                if analysis_active:
                    raise ToolInputError(
                        f"程序 {program_id} 正在进行自动分析，无法删除；"
                        "请先调用 analysis_cancel 取消分析并等待终态后再删除"
                    )
            with self._lock:
                still_open = resolved_id in self._programs or any(
                    item.project_key == project_key for item in self._programs.values()
                )
            if still_open:
                raise ToolInputError(
                    "程序会话仍处于打开状态，请先 program(action='close') 或传 force=True 强制删除"
                )

            self._invoke_prewarm_cancel(resolved_id)
            self._invalidate_objc_caches(resolved_id, refresh_objc_state=False)
            search_index.bump_program_generation(resolved_id)

            if (
                location_text
                and location_text != "None"
                and project_name
                and project_name not in {".", ".."}
                and not project_name.startswith(".")
                and Path(project_name).name == project_name
            ):
                location = Path(location_text)
                if location.is_dir():
                    exact_names = {
                        f"{project_name}.gpr",
                        f"{project_name}.rep",
                        f"{project_name}.lock",
                        f"{project_name}.lock~",
                        f"{project_name}.mcp_session.json",
                    }
                    sidecar_prefix = f"{project_name}.mcp_"
                    for entry in sorted(location.iterdir(), key=lambda p: p.name):
                        name = entry.name
                        if name.startswith("."):
                            continue
                        if name not in exact_names and not name.startswith(sidecar_prefix):
                            continue
                        size = self._measure_path_bytes(entry)
                        try:
                            if entry.is_symlink() or not entry.is_dir():
                                entry.unlink(missing_ok=True)
                            else:
                                shutil.rmtree(entry)
                        except FileNotFoundError:
                            continue
                        except OSError:
                            _LOGGER.warning("删除程序 %s 的磁盘产物 %s 失败", resolved_id, name, exc_info=True)
                            continue
                        removed_paths.append(name)
                        freed_bytes += size

            with self._lock:
                self._explicitly_closed.discard(resolved_id)
                self._objc_pending_programs.discard(resolved_id)
                self._objc_resolved_entries.pop(resolved_id, None)
                self._seed_catalogs.pop(resolved_id, None)
                self._program_analysis_profiles.pop(resolved_id, None)
                self._materialized_seed_entries.pop(resolved_id, None)
                self._search_index_locks.pop(resolved_id, None)
            if record is None:
                self._invoke_close_hook(resolved_id)

        return {
            "program_id": resolved_id,
            "deleted": True,
            "removed_paths": removed_paths,
            "freed_bytes": freed_bytes,
        }

    def _refresh_objc_pending_state(self, program_id: str, program: Any) -> None:
        """在持有程序回合时同步纯 Python 的 _objc_pending_programs 与分析档位状态表。"""

        try:
            state = analyzers.read_state(program)
            is_pending = state["objc_messages"] == analyzers.OBJC_PENDING
            profile = state.get("analysis_profile")
        except Exception:
            is_pending = False
            profile = None
        with self._lock:
            if program_id not in self._programs:
                self._objc_pending_programs.discard(program_id)
                self._program_analysis_profiles.pop(program_id, None)
                return
            self._program_analysis_profiles[program_id] = profile
            if is_pending:
                self._objc_pending_programs.add(program_id)
            else:
                self._objc_pending_programs.discard(program_id)

    def _invalidate_objc_caches(
        self, program_id: str, *, refresh_objc_state: bool = True
    ) -> None:
        self._dispose_decompilers(program_id)
        self._close_memory_mirror(program_id)
        self._artifact_cache.clear_program(program_id)
        with self._lock:
            cached = self._objc_metadata_cache.pop(program_id, None)
            self._objc_resolve_skipped.discard(program_id)
            self._objc_resolved_entries.pop(program_id, None)
            self._objc_build_locks.pop(program_id, None)
            self._strings_build_locks.pop(program_id, None)
            self._objc_resolve_locks.pop(program_id, None)
            self._memory_mirror_locks.pop(program_id, None)
            record = self._programs.get(program_id) if refresh_objc_state else None
        if cached is not None:
            try:
                cached.close_underlying()
            except Exception:
                _LOGGER.warning("释放程序 %s 的 ObjC 元数据缓存失败", program_id, exc_info=True)
        if record is not None:
            get_program = getattr(record.api, "getCurrentProgram", None)
            if callable(get_program):
                current_program = get_program()
                self._refresh_objc_pending_state(program_id, current_program)
                if self._is_program_analyzed(current_program):
                    self._invoke_prewarm(program_id)

    def _dispose_decompilers(self, program_id: str) -> None:
        """排空并释放某程序会话对应的全部池化 DecompInterface 实例。"""

        self._decompiler_pool.dispose_program(program_id)

    def _flush_decompilers(self, program_id: str) -> None:
        """刷新某程序池化 DecompInterface 的内部缓存以复用 C++ 子进程；不支持或失败时回退 dispose。"""

        pool = self._decompiler_pool
        extracted: list[tuple[tuple[str, int | None], Any]] = []
        with pool._lock:
            keys = [k for k in pool._by_key if k[0] == program_id]
            for key in keys:
                ids = pool._by_key.pop(key, [])
                for entry_id in ids:
                    entry = pool._idle.pop(entry_id, None)
                    if entry is not None:
                        extracted.append((key, entry.decompiler))
        if not extracted:
            return
        to_dispose: list[Any] = []
        for (_pid, max_instructions), decompiler in extracted:
            flush_fn = getattr(decompiler, "flushCache", None)
            if callable(flush_fn):
                try:
                    flush_fn()
                except Exception:
                    _LOGGER.warning(
                        "刷新池化 DecompInterface 缓存失败，回退释放子进程", exc_info=True
                    )
                    to_dispose.append(decompiler)
                else:
                    with self._lock:
                        still_open = program_id in self._programs
                    if not still_open:
                        to_dispose.append(decompiler)
                    else:
                        pool.return_idle(program_id, max_instructions, decompiler)
            else:
                to_dispose.append(decompiler)
        if to_dispose:
            with pool._lock:
                for decompiler in to_dispose:
                    pool._use_counts.pop(id(decompiler), None)
            pool._safe_dispose(to_dispose)

    def checkout_decompiler(
        self,
        program_id: str,
        max_instructions: int | None = None,
        *,
        timeout: float | None = None,
    ) -> Any | None:
        """尝试从全局有界池中借出一个已打开该程序的 DecompInterface；空则返回 None。"""

        program_id = self._resolve_open_id(program_id)
        return self._decompiler_pool.checkout(program_id, max_instructions, timeout=timeout)

    def checkin_decompiler(
        self, program_id: str, max_instructions: int | None, decompiler: Any
    ) -> bool:
        """把健康的 DecompInterface 归还全局池；程序已关闭时释放槽位并返回 False（调用方应 dispose）。"""

        program_id = self._resolve_open_id(program_id)
        with self._lock:
            if program_id not in self._programs:
                self._decompiler_pool.release_slot(None)
                return False
        return self._decompiler_pool.checkin(program_id, max_instructions, decompiler)

    def release_decompiler_slot(self, decompiler: Any | None = None) -> None:
        """释放未归还池的活跃反编译器槽位（创建失败或反编译异常时调用）。"""

        self._decompiler_pool.release_slot(decompiler)

    def search_index_path(self, program_id: str) -> Path | None:
        """返回该程序会话对应的持久化 SQLite 搜索索引路径；无持久化项目目录时返回 None。"""

        program_id = self._resolve_open_id(program_id)
        with self._lock:
            record = self._programs.get(program_id)
        if record is None:
            return None
        location_text, project_name = record.project_key
        if not location_text or location_text == "None":
            return None
        return Path(location_text) / f"{project_name}.mcp_index.sqlite3"

    def memory_mirror_path(self, program_id: str) -> Path | None:
        """返回该程序会话对应的持久化 mmap 内存镜像路径；无持久化项目目录时返回 None。"""

        program_id = self._resolve_open_id(program_id)
        with self._lock:
            record = self._programs.get(program_id)
        if record is None:
            return None
        location_text, project_name = record.project_key
        if not location_text or location_text == "None":
            return None
        return Path(location_text) / f"{project_name}.mcp_mem.bin"

    def xref_cache_path(self, program_id: str) -> Path | None:
        """返回该程序会话对应的持久化 CSR 常量引用缓存路径；无持久化项目目录时返回 None。"""

        program_id = self._resolve_open_id(program_id)
        with self._lock:
            record = self._programs.get(program_id)
        if record is None:
            return None
        location_text, project_name = record.project_key
        if not location_text or location_text == "None":
            return None
        return Path(location_text) / f"{project_name}.mcp_xrefs.bin"

    def seed_catalog_path(self, program_id: str) -> Path | None:
        """返回该程序会话对应的持久化种子函数目录路径；无持久化项目目录时返回 None。"""

        program_id = self._resolve_open_id(program_id)
        with self._lock:
            record = self._programs.get(program_id)
        if record is None:
            return None
        location_text, project_name = record.project_key
        if not location_text or location_text == "None":
            return None
        return Path(location_text) / f"{project_name}.mcp_seeds.json"

    def _extract_or_load_seed_catalog(self, program_id: str, binary: Path) -> Any | None:
        """打开本地二进制时最佳努力提取并持久化 .mcp_seeds.json（已存在且新鲜则跳过）。"""

        seed_mod = _import_seed_catalog()
        if seed_mod is None:
            return None
        try:
            st = binary.stat()
        except OSError:
            return None
        seed_path = self.seed_catalog_path(program_id)
        if seed_path is not None and seed_path.is_file():
            try:
                existing = seed_mod.load_seed_catalog(seed_path)
            except Exception:
                existing = None
            if (
                existing is not None
                and getattr(existing, "file_size", None) == st.st_size
                and getattr(existing, "file_mtime_ns", None) == st.st_mtime_ns
            ):
                with self._lock:
                    if program_id in self._programs:
                        self._seed_catalogs[program_id] = existing
                self.disk_cache_budget.touch(seed_path)
                return existing
        try:
            catalog = seed_mod.extract_seed_catalog(binary)
        except Exception:
            _LOGGER.debug("提取二进制 %s 的种子函数目录失败（非致命）", binary, exc_info=True)
            return None
        if catalog is None:
            return None
        if seed_path is not None:
            try:
                seed_mod.save_seed_catalog(catalog, seed_path)
                self.disk_cache_budget.touch(seed_path)
            except Exception:
                _LOGGER.debug("持久化 %s 失败（非致命）", seed_path, exc_info=True)
        with self._lock:
            if program_id in self._programs:
                self._seed_catalogs[program_id] = catalog
        return catalog

    def load_seed_catalog(self, program_id: str) -> Any | None:
        """纯 Python 加载该程序的种子函数目录（绝不触碰 ProgramDB，可供免锁直读与懒物化使用）。"""

        program_id = self._resolve_open_id(program_id)
        with self._lock:
            cached = self._seed_catalogs.get(program_id)
            record = self._programs.get(program_id)
        seed_path = self.seed_catalog_path(program_id)
        if cached is not None:
            if seed_path is not None and seed_path.is_file():
                self.disk_cache_budget.touch(seed_path)
            return cached
        seed_mod = _import_seed_catalog()
        if seed_mod is None:
            return None
        candidates: list[Path] = []
        if seed_path is not None:
            candidates.append(seed_path)
        if record is not None:
            location_text, project_name = record.project_key
            if location_text and location_text != "None":
                helper_path = getattr(seed_mod, "seed_catalog_path", None)
                if callable(helper_path):
                    alt = helper_path(Path(location_text) / f"{project_name}.rep")
                    if alt not in candidates:
                        candidates.append(alt)
        for path in candidates:
            if not path.is_file():
                continue
            try:
                catalog = seed_mod.load_seed_catalog(path)
            except Exception:
                catalog = None
            if catalog is not None:
                with self._lock:
                    if program_id in self._programs:
                        self._seed_catalogs[program_id] = catalog
                self.disk_cache_budget.touch(path)
                return catalog
        return None

    def needs_seed_materialization(
        self, program_id: str, address: str | None = None
    ) -> bool:
        """纯 Python 快速判断反编译前是否可能需要写锁以懒物化种子函数（严禁触碰 Ghidra DB）。"""

        program_id = self._resolve_open_id(program_id)
        with self._lock:
            if program_id not in self._programs:
                return False
            profile = self._program_analysis_profiles.get(program_id)
            materialized = self._materialized_seed_entries.get(program_id, ())
        if profile not in (None, "turbo"):
            return False
        catalog = self.load_seed_catalog(program_id)
        if catalog is None:
            return False
        if address is None:
            return True
        addr_int = _parse_addr_int(address)
        if addr_int is None:
            return False
        seed = catalog.lookup_enclosing(addr_int)
        if seed is None:
            return False
        return seed.entry not in materialized

    def materialize_seed_function(self, program_id: str, addr_int: int) -> Any | None:
        """在写锁回合下基于已验证的种子边界安全物化函数（严禁在读锁下调用）。"""

        program_id = self.resolve_program_id(program_id, include_restorable=True)
        catalog = self.load_seed_catalog(program_id)
        if catalog is None:
            return None
        seed = catalog.lookup_enclosing(addr_int)
        if seed is None:
            return None
        api = self.get(program_id)
        program = api.getCurrentProgram()
        entry_addr = _resolve_entry_address(api, program, seed.entry)
        if entry_addr is None:
            return None
        func_mgr = program.getFunctionManager()
        existing = func_mgr.getFunctionContaining(entry_addr)
        if existing is not None:
            with self._lock:
                self._materialized_seed_entries.setdefault(program_id, set()).add(seed.entry)
            return existing
        listing = program.getListing()
        if listing.getDefinedDataContaining(entry_addr) is not None:
            _LOGGER.debug(
                "拒绝物化种子函数 0x%x：入口处存在已定义数据",
                seed.entry,
            )
            return None
        with program_transaction(program, f"Materialize seed function at 0x{seed.entry:x}"):
            created = _run_materialize_commands(program, entry_addr)
        if created is None:
            return None
        with self._lock:
            self._materialized_seed_entries.setdefault(program_id, set()).add(seed.entry)
        self._artifact_cache.pop_key((program_id, "functions_index"))
        db_path = self.search_index_path(program_id)
        if db_path is not None and db_path.is_file():
            upsert_fn = getattr(search_index, "upsert_function", None) or getattr(
                search_index, "insert_function", None
            )
            if callable(upsert_fn):
                with self.search_index_lock(program_id):
                    try:
                        upsert_fn(
                            db_path,
                            str(created.getEntryPoint()),
                            str(created.getName()),
                            str(created.getSignature()) if hasattr(created, "getSignature") else "",
                            bool(created.isExternal()) if hasattr(created, "isExternal") else False,
                            bool(created.isThunk()) if hasattr(created, "isThunk") else False,
                        )
                    except Exception:
                        _LOGGER.debug("增量更新物化函数 SQLite 索引失败（非致命）", exc_info=True)
        return created

    def active_disk_cache_paths(self) -> list[Path]:
        """返回当前全部已打开程序的持久化索引、mmap 镜像、引用缓存与种子目录路径，防止被磁盘 LRU 误淘汰。"""

        with self._lock:
            records = list(self._programs.values())
        paths: list[Path] = []
        for record in records:
            location_text, project_name = record.project_key
            if not location_text or location_text == "None":
                continue
            root = Path(location_text)
            paths.append(root / f"{project_name}.mcp_index.sqlite3")
            paths.append(root / f"{project_name}.mcp_mem.bin")
            paths.append(root / f"{project_name}.mcp_xrefs.bin")
            paths.append(root / f"{project_name}.mcp_seeds.json")
        return paths

    def search_index_lock(self, program_id: str) -> RLock:
        program_id = self._resolve_open_id(program_id)
        with self._lock:
            return self._search_index_locks.setdefault(program_id, RLock())

    def _close_memory_mirror(self, program_id: str) -> None:
        with self._lock:
            mirror = self._memory_mirrors.pop(program_id, None)
        if mirror is not None:
            mirror.close()

    def get_existing_memory_mirror(self, program_id: str) -> memory_cache.MemoryMirror | None:
        """不触碰 Ghidra API，返回已就绪的只读 mmap 内存镜像（支持后台分析期间豁免 program_busy）。"""

        program_id = self._resolve_open_id(program_id)
        bin_path = self.memory_mirror_path(program_id)
        if bin_path is None:
            return None
        with self._lock:
            existing = self._memory_mirrors.get(program_id)
            if existing is not None and existing.bin_path.is_file():
                self.disk_cache_budget.touch(bin_path)
                return existing
            mirror_lock = self._memory_mirror_locks.setdefault(program_id, RLock())
        with mirror_lock:
            with self._lock:
                existing = self._memory_mirrors.get(program_id)
                if existing is not None and existing.bin_path.is_file():
                    self.disk_cache_budget.touch(bin_path)
                    return existing
            mirror = memory_cache.open_existing_memory_mirror(
                bin_path, disk_budget=self.disk_cache_budget
            )
            if mirror is None:
                return None
            with self._lock:
                if program_id in self._programs:
                    self._memory_mirrors[program_id] = mirror
                    return mirror
            mirror.close()
            return None

    def has_existing_memory_mirror(self, program_id: str) -> bool:
        """快速判断是否已存在可安全无锁读取的持久化 mmap 内存镜像。"""

        program_id = self._resolve_open_id(program_id)
        bin_path = self.memory_mirror_path(program_id)
        if bin_path is None:
            return False
        with self._lock:
            existing = self._memory_mirrors.get(program_id)
            if existing is not None and existing.bin_path.is_file():
                return True
        return bin_path.is_file() and memory_cache._meta_path_for(bin_path).is_file()

    def get_memory_mirror(
        self, program_id: str, api: Any, blocks: list[Any], unsigned_bytes_fn: Any
    ) -> memory_cache.MemoryMirror | None:
        """获取该程序的零堆内存只读 mmap 镜像；无持久化项目目录时返回 None。"""

        program_id = self._resolve_open_id(program_id)
        bin_path = self.memory_mirror_path(program_id)
        if bin_path is None:
            return None
        with self._lock:
            existing = self._memory_mirrors.get(program_id)
            if existing is not None and existing.bin_path.is_file():
                self.disk_cache_budget.touch(bin_path)
                return existing
            mirror_lock = self._memory_mirror_locks.setdefault(program_id, RLock())
        with mirror_lock:
            with self._lock:
                existing = self._memory_mirrors.get(program_id)
                if existing is not None and existing.bin_path.is_file():
                    self.disk_cache_budget.touch(bin_path)
                    return existing
            mirror = memory_cache.build_or_open_memory_mirror(
                bin_path,
                api,
                blocks,
                unsigned_bytes_fn,
                disk_budget=self.disk_cache_budget,
            )
            with self._lock:
                if program_id in self._programs:
                    self._memory_mirrors[program_id] = mirror
                    return mirror
            mirror.close()
            return None

    def patch_memory_mirror(
        self, program_id: str, block_start_text: str, offset_in_block: int, data: bytes
    ) -> bool:
        """原地 pwrite 更新 mmap 内存镜像；文件不存在时直接返回 True（无需处理）。"""

        program_id = self._resolve_open_id(program_id)
        bin_path = self.memory_mirror_path(program_id)
        if bin_path is None or not bin_path.is_file():
            return True
        with self._lock:
            mirror_lock = self._memory_mirror_locks.setdefault(program_id, RLock())
        with mirror_lock:
            return memory_cache.patch_memory_mirror(bin_path, block_start_text, offset_in_block, data)

    def invalidate_memory_mirror(self, program_id: str) -> None:
        program_id = self._resolve_open_id(program_id)
        self._close_memory_mirror(program_id)
        bin_path = self.memory_mirror_path(program_id)
        if bin_path is not None:
            memory_cache.remove_memory_mirror_files(bin_path)

    def invalidate_search_index(self, program_id: str) -> None:
        """标记持久化搜索索引失效并清理磁盘文件（程序全量重分析或结构变更后调用）。"""

        program_id = self._resolve_open_id(program_id)
        search_index.bump_program_generation(program_id)
        path = self.search_index_path(program_id)
        if path is not None:
            with self.search_index_lock(program_id):
                for suffix in ("", "-wal", "-shm"):
                    candidate = Path(f"{path}{suffix}")
                    try:
                        candidate.unlink(missing_ok=True)
                    except OSError:
                        pass

    def invalidate_xref_cache(self, program_id: str) -> None:
        """清理持久化常量引用缓存（.mcp_xrefs.bin）。"""

        program_id = self._resolve_open_id(program_id)
        xref_path = self.xref_cache_path(program_id)
        if xref_path is not None:
            try:
                from . import xref_cache as _xref_cache

                _xref_cache.remove_xref_cache_file(xref_path)
            except Exception:
                try:
                    xref_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def cache_stats(self) -> dict[str, Any]:
        """返回四层缓存的实时水位、命中率与淘汰统计。"""

        with self._lock:
            mirrors = list(self._memory_mirrors.values())
            objc_cached = len(self._objc_metadata_cache)
            open_programs = len(self._programs)
            program_evictions = self._program_evictions
        return {
            "programs": {
                "open": open_programs,
                "max_open": self._max_open_programs,
                "idle_seconds": int(self._program_idle_seconds),
                "evictions": program_evictions,
            },
            "decompiler_pool": self._decompiler_pool.stats(),
            "artifact_cache": self._artifact_cache.stats(),
            "mmap_cache": {
                "mapped_programs": len(mirrors),
                "total_mb": round(sum(m.total_bytes for m in mirrors) / (1024 * 1024), 2),
            },
            "objc_metadata_programs": objc_cached,
            "disk_cache": self.disk_cache_budget.stats(),
        }

    def cached_artifact(self, program_id: str, key: str, loader: Callable[[], Any]) -> Any:
        """按 (program_id, key) 缓存只读索引（全局字节预算 LRU + 空闲 TTL + singleflight）。"""

        program_id = self._resolve_open_id(program_id)
        cache_key = (program_id, key)
        hit, cached = self._artifact_cache.get(cache_key)
        if hit:
            return cached
        build_lock = self._artifact_build_locks[hash(cache_key) % len(self._artifact_build_locks)]
        with build_lock:
            hit, cached = self._artifact_cache.get(cache_key)
            if hit:
                return cached
            value = loader()
            with self._lock:
                still_open = program_id in self._programs
            if still_open:
                self._artifact_cache.put(cache_key, value)
            return value

    def cached_objc_metadata(self, program: Any, loader: Callable[[Any], Any]) -> Any:
        """按已打开的程序会话缓存只读 Objc2TypeMetadata（带 singleflight 防并发惊群）。"""

        found = self._find_program_record(program)
        if found is None:
            return loader(program)
        program_id = found[0]
        with self._lock:
            if program_id in self._objc_metadata_cache:
                return self._objc_metadata_cache[program_id]
            if program_id not in self._programs:
                return loader(program)
            build_lock = self._objc_build_locks.setdefault(program_id, RLock())
        with build_lock:
            with self._lock:
                if program_id in self._objc_metadata_cache:
                    return self._objc_metadata_cache[program_id]
            metadata = loader(program)
            wrapped = _CachedObjcMetadata(metadata)
            with self._lock:
                if program_id in self._programs:
                    self._objc_metadata_cache[program_id] = wrapped
                    return wrapped
            wrapped.close_underlying()
            return metadata

    def cached_strings(
        self, program_id: str, loader: Callable[[], tuple[dict[str, object], ...]]
    ) -> tuple[dict[str, object], ...]:
        """按程序缓存已定义字符串表（受全局字节预算 LRU + singleflight 管控）。"""

        return self.cached_artifact(program_id, "strings_index", loader)

    def save(
        self,
        program_id: str,
        *,
        preserve_search_index: bool = False,
        preserve_memory_mirror: bool = False,
        preserve_decompilers: bool = False,
        preserve_decompile_cache: bool = False,
        dispose_decompilers: bool = False,
    ) -> None:
        program_id = self.resolve_program_id(program_id, include_restorable=True)
        if dispose_decompilers:
            self._dispose_decompilers(program_id)
        elif not preserve_decompilers:
            self._flush_decompilers(program_id)
        if not preserve_decompile_cache:
            self._artifact_cache.clear_prefix(program_id, "decompile:")
        self._artifact_cache.pop_key((program_id, "strings_index"))
        self._artifact_cache.pop_key((program_id, "symbols_index"))
        self._artifact_cache.pop_key((program_id, "functions_index"))
        self._artifact_cache.pop_key((program_id, "memory_blocks_bytes"))
        if not preserve_search_index:
            self.invalidate_search_index(program_id)
        if not preserve_memory_mirror:
            self.invalidate_memory_mirror(program_id)
        api = self.get(program_id)
        self.runtime.save(api)

    def save_after_rename(
        self,
        program_id: str,
        *,
        address: str,
        old_name: str,
        new_name: str,
        is_function: bool,
    ) -> None:
        """单点重命名后的快速持久化：原地增量同步 SQLite FTS5，避免删库重建。"""

        program_id = self.resolve_program_id(program_id, include_restorable=True)
        index_synced = True
        db_path = self.search_index_path(program_id)
        if db_path is not None and db_path.is_file():
            with self.search_index_lock(program_id):
                if is_function:
                    index_synced = search_index.update_function_name(db_path, address, new_name)
                else:
                    index_synced = search_index.update_symbol_name(
                        db_path, address, old_name, new_name
                    )
        self.save(
            program_id,
            preserve_search_index=index_synced,
            preserve_memory_mirror=True,
        )

    def analyze(self, program_id: str, *, plan: AnalysisPlan | None = None) -> None:
        program_id = self.resolve_program_id(program_id, include_restorable=True)
        self._invalidate_objc_caches(program_id, refresh_objc_state=False)
        self.invalidate_search_index(program_id)
        self.invalidate_xref_cache(program_id)
        # 自动分析不修改二进制原始内存字节，保留 .mcp_mem.bin 使分析期间 memory_read/memory_search 仍可无锁直读。
        program = self.get(program_id).getCurrentProgram()
        if plan is not None:
            self.runtime.analyze(
                program,
                plan=plan,
                mirror_bin_path=self.memory_mirror_path(program_id),
                xref_cache_path=self.xref_cache_path(program_id),
            )
        else:
            self.runtime.analyze(program)
        self._refresh_objc_pending_state(program_id, program)
        self._invoke_prewarm(program_id)

    def analysis_state(self, program_id: str) -> dict[str, str | None]:
        return analyzers.read_state(self.get(program_id).getCurrentProgram())

    def analyzer_catalog(self, program_id: str) -> list[dict[str, object]]:
        self.runtime.ensure_started()
        return analyzers.list_analyzers(self.get(program_id).getCurrentProgram())

    def analyzer_names(self, program_id: str) -> list[str]:
        self.runtime.ensure_started()
        return analyzers.analyzer_names(self.get(program_id).getCurrentProgram())

    def run_analyzer(
        self,
        program_id: str,
        name: str,
        function_addresses: list[Any],
        *,
        timeout_seconds: int,
    ) -> dict[str, object]:
        """在给定函数体上同步运行一个分析器并持久化；调用方已持有该程序的回合。"""

        from ghidra.program.model.address import AddressSet

        program_id = self.resolve_program_id(program_id, include_restorable=True)
        program = self.get(program_id).getCurrentProgram()
        body = AddressSet()
        for function in function_addresses:
            body.add(function.getBody())

        def remember(target: Any) -> None:
            for function in function_addresses:
                analyzers.remember_objc_resolved(target, function.getEntryPoint())

        log = self.runtime.run_analyzer_on(
            program,
            name,
            body,
            timeout_seconds=timeout_seconds,
            persist=lambda: self.save(program_id),
            after=remember if name == analyzers.OBJC_MESSAGE_ANALYZER else None,
        )
        self._invalidate_objc_caches(program_id)
        if name == analyzers.OBJC_MESSAGE_ANALYZER:
            with self._lock:
                if program_id in self._objc_pending_programs:
                    resolved_set = self._objc_resolved_entries.setdefault(program_id, set())
                    for function in function_addresses:
                        norm = _normalize_addr_key(function.getEntryPoint())
                        if norm is not None:
                            resolved_set.add(norm)
        return {"analyzer": name, "functions": len(function_addresses), "log_tail": log[-2000:]}

    def needs_objc_resolve(self, program_id: str, address: str | None = None) -> bool:
        """纯 Python 快速判断反编译前是否可能需要按需 ObjC 解析（严禁在获取 ProgramLocks 前触碰 Ghidra DB）。"""

        program_id = self._resolve_open_id(program_id)
        with self._lock:
            if (
                program_id not in self._programs
                or program_id in self._objc_resolve_skipped
                or program_id not in self._objc_pending_programs
            ):
                return False
            if address is not None:
                norm = _normalize_addr_key(address)
                if norm is not None and norm in self._objc_resolved_entries.get(program_id, ()):
                    return False
            return True

    def resolve_objc_messages(
        self, program_id: str, function: Any, *, timeout_seconds: int
    ) -> bool:
        program_id = self.resolve_program_id(program_id, include_restorable=True)
        entry_text = str(function.getEntryPoint()) if hasattr(function, "getEntryPoint") else None
        norm_entry = _normalize_addr_key(entry_text)
        with self._lock:
            if norm_entry is not None and norm_entry in self._objc_resolved_entries.get(
                program_id, ()
            ):
                return True
        program = self.get(program_id).getCurrentProgram()
        with self._lock:
            if program_id in self._objc_resolve_skipped:
                return analyzers.objc_messages_resolved_for(program, function)
            resolve_lock = self._objc_resolve_locks.setdefault(program_id, RLock())

        def _persist_objc() -> None:
            if entry_text is not None:
                self._artifact_cache.clear_prefix(program_id, f"decompile:{entry_text}:")
            self.save(
                program_id,
                preserve_search_index=True,
                preserve_memory_mirror=True,
                preserve_decompilers=True,
                preserve_decompile_cache=True,
            )

        with resolve_lock:
            with self._lock:
                if norm_entry is not None and norm_entry in self._objc_resolved_entries.get(
                    program_id, ()
                ):
                    return True
                if program_id in self._objc_resolve_skipped:
                    return analyzers.objc_messages_resolved_for(program, function)
            resolved, failed = self.runtime._resolve_objc_messages_status(
                program,
                function,
                timeout_seconds=timeout_seconds,
                persist=_persist_objc,
            )
            if failed:
                with self._lock:
                    self._objc_resolve_skipped.add(program_id)
                _LOGGER.info(
                    "程序 %s 按需 ObjC 消息解析失败或超时，后续反编译将跳过按需解析（可用 analyzer_run 手动补跑）",
                    program_id,
                )
            elif resolved:
                if norm_entry is not None:
                    with self._lock:
                        self._objc_resolved_entries.setdefault(program_id, set()).add(norm_entry)
            else:
                with self._lock:
                    self._objc_pending_programs.discard(program_id)
            return resolved

    def close_all(self) -> None:
        self._stop_program_reaper()
        with self._lock:
            program_ids = tuple(self._programs)
        _LOGGER.info("close_all: closing %d open program(s)", len(program_ids))
        failures: list[BaseException] = []
        for program_id in program_ids:
            try:
                self.close(program_id)
            except BaseException as error:
                failures.append(error)
        pool = getattr(self, "_decompiler_pool", None)
        if pool is not None:
            pool.dispose_all()
        _LOGGER.info(
            "close_all: finished, %d closed, %d failed",
            len(program_ids) - len(failures),
            len(failures),
        )
        if len(failures) == 1:
            raise failures[0]
        if failures:
            raise BaseExceptionGroup("关闭多个程序会话失败", failures)
