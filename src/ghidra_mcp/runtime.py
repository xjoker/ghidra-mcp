"""PyGhidra JVM 与已打开程序的生命周期所有权。"""

from __future__ import annotations

from contextlib import contextmanager, suppress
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
import weakref

from . import analyzers, decompile_cache, dyld, memory_cache, observability, search_index, swift_demangler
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


_MINIMUM_GHIDRA_VERSION = (12, 2, 0)
_MINIMUM_GHIDRA_VERSION_REASON = (
    "本服务依赖 12.2 的 dyld_shared_cache 导入选项与 Swift 分析，"
    "且需要 12.1.3 起的安全修复（GP-7064 XML *.bytes 路径穿越、GP-7061 ELF 导入回归）"
)
_VERSION = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?(?:[-._\s].*)?")
_PROGRAM_ID_PREFIX = re.compile(r"[0-9a-f]{8,31}")
_DYLD_COMPONENT_OPTIONS = ("-loader-libobjc", "-loader-constData", "-loader-textStubs", "-loader-readOnlyData")
RAW_BINARY_LOADER, _RAW_BINARY_BASE_ARG = "BinaryLoader", "-loader-baseAddr"
_PROGRAM_INFO_OPTIONS = ("Executable Format", "Executable MD5", "Executable SHA256", "Created With Ghidra Version", "Date Created")
_SIDECAR_SUFFIXES = (".mcp_index.sqlite3", ".mcp_decomp.sqlite3", ".mcp_mem.bin", ".mcp_xrefs.bin", ".mcp_seeds.json")
_JVM_SIGTERM_FORWARDER: list[Any] = []
SIGTERM_NOT_HANDLED: Any = object()


def _auto_inline_outlined_enabled() -> bool:
    return os.environ.get("GHIDRA_MCP_AUTO_INLINE_OUTLINED", "").strip().lower() in {"1", "true", "yes", "on"}


@contextmanager
def _optional_subtransaction(program: Any, description: str) -> Iterator[None]:
    """Open a transaction only when ``program`` is not already inside an outer transaction."""
    get_tx = getattr(program, "getCurrentTransactionInfo", None)
    in_tx = False
    if callable(get_tx):
        try:
            in_tx = get_tx() is not None
        except Exception:
            in_tx = False
    if in_tx:
        yield
        return
    with program_transaction(program, description):
        yield


def _maybe_mark_outlined_leaf_functions(program: Any, *, max_instructions: int = 8) -> int | None:
    if not _auto_inline_outlined_enabled():
        return None
    try:
        import jpype

        helper = jpype.JClass("ghidra.mcp.OutlinedFunctionHelper") if jpype.isJVMStarted() else None
    except Exception:
        return None
    if helper is None:
        return None
    method = getattr(helper, "markOutlinedLeafFunctions", None)
    if not callable(method):
        return None
    try:
        with _optional_subtransaction(program, "Mark outlined leaf functions inline"):
            marked = int(method(program, int(max_instructions)))
        _LOGGER.info("OutlinedFunctionHelper 标记 %d 个 OUTLINED_FUNCTION_* 叶函数为 inline", marked)
        return marked
    except Exception:
        _LOGGER.warning("OutlinedFunctionHelper markOutlinedLeafFunctions 失败，继续分析", exc_info=True)
        return None


def _format_version(version: tuple[int, int, int]) -> str:
    return ".".join(str(p) for p in version)


def _format_ambiguous_program_ids(matches: list[str], prefix: str) -> str:
    shown_len = min(32, max(12, len(prefix) + 4))
    shown = [m[:shown_len] for m in matches[:10]]
    return ", ".join([*shown, f"... 共 {len(matches)} 项"] if len(matches) > 10 else shown)


def _parse_version(text: str) -> tuple[int, int, int] | None:
    if (m := _VERSION.fullmatch(text.strip())) is None:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)


def _read_ghidra_version(install_dir: Path) -> tuple[int, int, int]:
    properties = install_dir / "Ghidra" / "application.properties"
    try:
        lines = properties.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        _LOGGER.error("无法确认 Ghidra 版本：未能读取 %s：%s", properties, error)
        raise WorkspaceError("无法确认 Ghidra 版本：未能读取安装目录中的 application.properties") from error
    for line in lines:
        key, sep, value = line.partition("=")
        if sep and key.strip() == "application.version":
            if (parsed := _parse_version(value)) is not None:
                return parsed
            break
    _LOGGER.error("无法确认 Ghidra 版本：%s 缺少有效的 application.version", properties)
    raise WorkspaceError("无法确认 Ghidra 版本：安装目录中的 application.properties 缺少有效的 application.version")


def _detach_current_thread_from_jvm() -> None:
    import jpype

    if jpype.isJVMStarted():
        jpype.JClass("java.lang.Thread").detach()


def ensure_context_class_loader() -> None:
    jpype = sys.modules.get("jpype")
    if jpype is None or not jpype.isJVMStarted():
        return
    thread = jpype.JClass("java.lang.Thread").currentThread()
    if thread.getContextClassLoader() is None:
        thread.setContextClassLoader(jpype.JClass("java.lang.ClassLoader").getSystemClassLoader())


def _forward_jvm_sigterm_to_python() -> None:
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

    signal_class, forwarder = jpype.JClass("sun.misc.Signal"), _SigtermForwarder()
    try:
        previous.append(signal_class.handle(signal_class("TERM"), forwarder))
    except Exception:
        _LOGGER.info("JVM does not own SIGTERM; leaving it to Python", exc_info=True)
        return
    _JVM_SIGTERM_FORWARDER.extend((forwarder, previous))


def _noop() -> None:
    return None


def _is_aarch64_program(program: Any) -> bool:
    return callable(fn := getattr(program, "getLanguageID", None)) and "aarch64" in str(fn()).lower()


def _is_macho_program(program: Any) -> bool:
    try:
        return analyzers.detect_program_traits(program).format_kind == "macho"
    except Exception:
        return False


def _parallel_scan_threads() -> int:
    profile = current_hardware_profile()
    return int(getattr(profile, "scan_threads", profile.engine_threads))


def _unsigned_bytes(raw: Any) -> bytes:
    if isinstance(raw, bytes):
        return raw
    if isinstance(raw, bytearray):
        return bytes(raw)
    try:
        return memoryview(raw).cast("B").tobytes()
    except (TypeError, ValueError):
        return bytes(int(b) & 0xFF for b in raw)


class _ValidatingBytesAdapter:
    __slots__ = ("_inner",)

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def getBytes(self, addr: Any, length: int) -> bytes:
        data = _unsigned_bytes(self._inner.getBytes(addr, length))
        if len(data) != length:
            raise RuntimeError(f"Short memory read at {addr}: expected {length}, got {len(data)}")
        return data


def _normalize_addr_key(address: Any) -> str | None:
    if address is None or not (text := str(address).strip().lower()):
        return None
    prefix, text = (f"{text.rpartition(':')[0]}:", text.rpartition(":")[2].strip()) if ":" in text else ("", text)
    text = text[2:] if text.startswith("0x") else text
    try:
        return f"{prefix}{int(text, 16):x}"
    except ValueError:
        return f"{prefix}{text}"


def _parse_addr_int(address: Any) -> int | None:
    if isinstance(address, bool) or address is None:
        return None
    if isinstance(address, int):
        return address if address >= 0 else None
    text = str(address).strip().lower()
    text = text.rpartition(":")[2].strip() if ":" in text else text
    text = text[2:] if text.startswith("0x") else text
    try:
        return int(text, 16) if text else None
    except ValueError:
        return None


def _import_seed_catalog() -> Any | None:
    try:
        from . import seed_catalog

        return seed_catalog
    except ImportError:
        return None


def _resolve_entry_address(api: Any, program: Any, entry_int: int) -> Any | None:
    if callable(to_addr := getattr(api, "toAddr", None)):
        for cand in (f"0x{entry_int:x}", f"{entry_int:x}", entry_int):
            try:
                if (resolved := to_addr(cand)) is not None:
                    return resolved
            except Exception:
                pass
    if callable(get_factory := getattr(program, "getAddressFactory", None)):
        try:
            factory = get_factory()
            space = factory.getDefaultAddressSpace() if factory is not None else None
            return space.getAddress(entry_int) if space is not None else None
        except Exception:
            return None
    return None


def _program_image_base_int(program: Any) -> int | None:
    if program is None or not callable(getter := getattr(program, "getImageBase", None)):
        return None
    try:
        base_obj = getter()
    except Exception:
        return None
    if base_obj is None:
        return None
    if callable(get_off := getattr(base_obj, "getOffset", None)):
        try:
            val = int(get_off())
            return val if val >= 0 else None
        except Exception:
            pass
    return _parse_addr_int(str(base_obj))


def _rebase_seed_catalog(catalog: Any, target_image_base: int | None) -> Any:
    if catalog is None or target_image_base is None or target_image_base <= 0:
        return catalog
    cat_base = getattr(catalog, "image_base", None)
    if isinstance(cat_base, bool) or not isinstance(cat_base, int) or cat_base == target_image_base:
        return catalog
    delta = target_image_base - cat_base
    raw_funcs = getattr(catalog, "functions", ())
    if cat_base > 0 and raw_funcs and any(int(fn.entry) < cat_base for fn in raw_funcs):
        return catalog
    if any(int(fn.entry) + delta < 0 for fn in raw_funcs):
        return catalog
    rebased_funcs = []
    for fn in raw_funcs:
        old_entry = int(fn.entry)
        new_entry = old_entry + delta
        new_end = None if fn.end is None else int(fn.end) + delta
        name = str(fn.name)
        if name == f"FUN_{old_entry:x}":
            name = f"FUN_{new_entry:x}"
        elif name == f"sub_{old_entry:x}":
            name = f"sub_{new_entry:x}"
        rebased_funcs.append(type(fn)(new_entry, new_end, name, fn.source))
    raw_dic = getattr(catalog, "data_in_code", ())
    rebased_dic = tuple(
        (int(s) + delta, int(e) + delta)
        for s, e in raw_dic
        if int(s) + delta >= 0 and int(e) + delta > int(s) + delta
    )
    cat_cls = type(catalog)
    try:
        return cat_cls(
            format=catalog.format,
            arch=catalog.arch,
            image_base=target_image_base,
            functions=tuple(rebased_funcs),
            data_in_code=rebased_dic,
            file_size=catalog.file_size,
            file_mtime_ns=catalog.file_mtime_ns,
        )
    except TypeError:
        try:
            return cat_cls(
                rebased_funcs,
                format=catalog.format,
                arch=catalog.arch,
                image_base=target_image_base,
                data_in_code=rebased_dic,
                file_size=catalog.file_size,
                file_mtime_ns=catalog.file_mtime_ns,
            )
        except Exception:
            return catalog


def _is_seed_addr_executable(api: Any, addr_int: int) -> bool:
    program = _program_of(api)
    if program is None:
        return True
    get_mem = getattr(program, "getMemory", None)
    if not callable(get_mem):
        return True
    try:
        memory = get_mem()
    except Exception:
        return True
    if memory is None:
        return True
    if (addr_obj := _resolve_entry_address(api, program, addr_int)) is None:
        return False
    get_block = getattr(memory, "getBlock", None)
    if not callable(get_block):
        return True
    try:
        block = get_block(addr_obj)
    except Exception:
        return False
    if block is None:
        return False
    if callable(is_exec := getattr(block, "isExecute", None)):
        try:
            if is_exec() is False:
                return False
        except Exception:
            pass
    if callable(is_init := getattr(block, "isInitialized", None)):
        try:
            if is_init() is False:
                return False
        except Exception:
            pass
    return True


def _run_materialize_commands(program: Any, entry_addr: Any) -> Any:
    from ghidra.app.cmd.disassemble import DisassembleCommand
    from ghidra.app.cmd.function import CreateFunctionCmd

    DisassembleCommand(entry_addr, None, True).applyTo(program)
    CreateFunctionCmd(entry_addr).applyTo(program)
    fm = program.getFunctionManager()
    fn = get_at(entry_addr) if callable(get_at := getattr(fm, "getFunctionAt", None)) else None
    return fn if fn is not None else fm.getFunctionContaining(entry_addr)


def _valid_project_name(name: Any, *, allow_dot_prefix: bool = True) -> bool:
    return isinstance(name, str) and bool(name) and name not in {".", ".."} and (allow_dot_prefix or not name.startswith(".")) and Path(name).name == name


def _program_of(api: Any) -> Any | None:
    return fn() if callable(fn := getattr(api, "getCurrentProgram", None)) else None


def _initialized_blocks(program: Any) -> list[Any]:
    memory = fn() if callable(fn := getattr(program, "getMemory", None)) else None
    return [b for b in memory.getBlocks() if b.isInitialized() and int(b.getSize()) > 0] if memory is not None else []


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
        return all(v is None for v in (self.language_id, self.compiler_spec_id, self.loader, self.fat_slice, self.dyld_image, self.base_address, self.symbols_sha256))

    def identity(self) -> str:
        slice_part = "" if self.fat_slice is None else f"{self.fat_slice.arch}:{self.fat_slice.offset}:{self.fat_slice.size}"
        parts = [self.language_id or "", self.compiler_spec_id or "", self.loader or "", slice_part, self.dyld_image or ""]
        if self.base_address is not None:
            parts.append(f"base={self.base_address}")
        if self.symbols_sha256 is not None:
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
    if not callable(fn := getattr(program, "getName", None)):
        return None
    try:
        return str(fn()).strip() or None
    except Exception:
        return None


def _is_project_lock_exception(error: BaseException) -> bool:
    seen: set[int] = set()
    cur: BaseException | None = error
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if "LockException" in type(cur).__name__ or "LockException" in (t := str(cur)) or "Unable to lock project" in t:
            return True
        cur = cur.__cause__ or cur.__context__
    return False


def _unlink_project_lock_files(location: Path | None, project_name: str) -> int:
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
    merged, seen, has_xmx = [heap_arg], {heap_arg}, heap_arg.startswith("-Xmx")
    for raw in extra_args:
        arg = raw.strip()
        if not arg or arg in seen or (arg.startswith("-Xmx") and has_xmx):
            continue
        has_xmx = has_xmx or arg.startswith("-Xmx")
        seen.add(arg)
        merged.append(arg)
    return tuple(merged)


class GhidraRuntime:
    def __init__(
        self, install_dir: Path, *, pyghidra_module: ModuleType | Any | None = None,
        analysis_timeout_seconds: int = 3600, jvm_max_heap: str = "70%", jvm_extra_args: tuple[str, ...] = (),
    ) -> None:
        self.install_dir = install_dir.resolve()
        if pyghidra_module is None:
            import pyghidra
            from pyghidra.launcher import HeadlessPyGhidraLauncher

            pyghidra_module, self._launcher_class = pyghidra, HeadlessPyGhidraLauncher
        else:
            self._launcher_class = getattr(pyghidra_module, "HeadlessPyGhidraLauncher", None)
        self.pyghidra, self.analysis_timeout_seconds = pyghidra_module, analysis_timeout_seconds
        self.jvm_args = _merge_jvm_args(jvm_heap_argument(jvm_max_heap), jvm_extra_args)
        self._launcher: object | None = None
        self._lock = RLock()
        self._program_cache_paths_resolver: Callable[[Any], tuple[Path | None, Path | None]] | None = None
        self._memory_mirror_materializer: Callable[[Any], bool] | None = None

    def set_program_cache_paths_resolver(self, resolver: Callable[[Any], tuple[Path | None, Path | None]] | None) -> None:
        self._program_cache_paths_resolver = resolver

    def set_memory_mirror_materializer(self, materializer: Callable[[Any], bool] | None) -> None:
        self._memory_mirror_materializer = materializer

    def _materialize_memory_mirror(self, program: Any, mirror_bin_path: Path) -> bool:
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
        try:
            if not (blocks := _initialized_blocks(program)):
                return False
            memory = program.getMemory()
            try:
                api_obj: Any = self._flat_api(program)
            except Exception:
                class _MemAdapter:
                    def getBytes(self, addr: Any, length: int) -> bytes:
                        raw = memory_cache.read_memory_bytes_java_safe(memory, addr, length)
                        if raw is None or len(raw) != length:
                            raise RuntimeError(f"Short memory read at {addr}: expected {length}, got {0 if raw is None else len(raw)}")
                        return raw

                api_obj = _MemAdapter()
            memory_cache.build_or_open_memory_mirror(mirror_bin_path, _ValidatingBytesAdapter(api_obj), blocks, _unsigned_bytes).close()
        except Exception:
            _LOGGER.warning("构建 .mcp_xrefs.bin 前物化只读内存镜像失败，跳过常量引用缓存构建", exc_info=True)
            return False
        return mirror_bin_path.is_file() and meta_path.is_file()

    def _maybe_build_parallel_const_refs(
        self, program: Any, monitor: Any, *, threads: int, mirror_bin_path: Path | None, xref_cache_path: Path | None
    ) -> None:
        if (mirror_bin_path is None or xref_cache_path is None) and self._program_cache_paths_resolver is not None:
            try:
                rm, rx = self._program_cache_paths_resolver(program)
            except Exception:
                rm, rx = None, None
            mirror_bin_path, xref_cache_path = mirror_bin_path or rm, xref_cache_path or rx
        if mirror_bin_path is None or xref_cache_path is None:
            return
        meta_path = memory_cache._meta_path_for(mirror_bin_path)
        if not (mirror_bin_path.is_file() and meta_path.is_file()) and not self._materialize_memory_mirror(program, mirror_bin_path):
            return
        if callable(build_xrefs := getattr(analyzers, "run_parallel_const_refs", None)):
            try:
                build_xrefs(program, mirror_bin_path, meta_path, xref_cache_path, threads, monitor)
            except Exception:
                _LOGGER.warning("Arm64ParallelConstRefEngine buildXrefCache 失败，继续分析", exc_info=True)

    def ensure_started(self) -> object:
        with self._lock:
            if self._launcher is None:
                if not self.install_dir.is_dir():
                    _LOGGER.error("Ghidra 安装目录不存在：%s", self.install_dir)
                    raise WorkspaceError("Ghidra 安装目录不存在：请将 GHIDRA_INSTALL_DIR 指向有效的 Ghidra 安装目录")
                if (version := _read_ghidra_version(self.install_dir)) < _MINIMUM_GHIDRA_VERSION:
                    detected, minimum = _format_version(version), _format_version(_MINIMUM_GHIDRA_VERSION)
                    _LOGGER.error("拒绝启动 JVM：%s 中的 Ghidra %s 低于最低支持版本 %s", self.install_dir, detected, minimum)
                    raise WorkspaceError(
                        f"Ghidra {detected} 低于最低支持版本 {minimum}：{_MINIMUM_GHIDRA_VERSION_REASON}。"
                        f"请安装 Ghidra {minimum} 或更高版本，并将 GHIDRA_INSTALL_DIR 指向新的安装目录"
                    )
                self._launcher = self._start_jvm()
            return self._launcher

    def _launch(self) -> object:
        if self._launcher_class is None:
            start_fn = self.pyghidra.start
            try:
                params = inspect.signature(start_fn).parameters
                accepts = "jvm_args" in params or any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
            except (TypeError, ValueError):
                accepts = False
            return start_fn(install_dir=self.install_dir, jvm_args=list(self.jvm_args)) if accepts else start_fn(install_dir=self.install_dir)
        launcher = self._launcher_class(install_dir=self.install_dir)
        launcher.add_vmargs(*self.jvm_args)
        launcher.start()
        return launcher

    def _start_jvm(self) -> object:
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
        try:
            ensure_context_class_loader()
        except Exception:
            _LOGGER.warning("Could not set the context class loader", exc_info=True)
        if (active_obs := observability.get_active_observability()) is not None:
            try:
                active_obs.sync_jvm_perf_registry()
            except Exception:
                _LOGGER.debug("Could not sync JVM PerfRegistry enabled state", exc_info=True)
        return outcome["launcher"]

    def heap_max_mb(self) -> int | None:
        if self._launcher is None or self._launcher_class is None:
            return None
        from java.lang import Runtime

        return int(Runtime.getRuntime().maxMemory()) // 2**20

    @contextmanager
    def _phase_monitor(self, *, deadline: float, publish_monitor: Callable[[Any], None] | None, cancel_requested: Callable[[], bool] | None) -> Iterator[Any]:
        remaining = max(1, int(math.ceil(deadline - monotonic()))) if self.analysis_timeout_seconds > 0 else self.analysis_timeout_seconds
        monitor = self.pyghidra.task_monitor(remaining)
        if publish_monitor is not None:
            publish_monitor(monitor)
        if cancel_requested is not None and cancel_requested() and callable(getattr(monitor, "cancel", None)):
            monitor.cancel()
        try:
            yield monitor
        finally:
            if callable(getattr(monitor, "cancel", None)):
                monitor.cancel()

    def analyze(
        self, program: Any, *, plan: AnalysisPlan | None = None, publish_monitor: Callable[[Any], None] | None = None,
        cancel_requested: Callable[[], bool] | None = None, mirror_bin_path: Path | None = None, xref_cache_path: Path | None = None,
    ) -> str:
        self.ensure_started()
        deadline = monotonic() + self.analysis_timeout_seconds

        def _should_continue() -> bool:
            return not ((cancel_requested is not None and cancel_requested()) or (self.analysis_timeout_seconds > 0 and monotonic() >= deadline))

        if plan is not None and plan.only is not None:
            only = plan.only

            def work(monitor: Any) -> str:
                try:
                    return analyzers.run_analyzer(
                        program, only, None, monitor,
                        after=analyzers.mark_objc_messages_resolved if only == analyzers.OBJC_MESSAGE_ANALYZER else None,
                    )
                finally:
                    monitor.cancel()
        else:
            if plan is not None:
                analyzers.apply_plan(program, plan)

            def work(monitor: Any) -> str:
                is_fast_like = plan is not None and plan.profile in ("fast", "turbo")
                if (is_fast_like or plan is None or plan.only is None) and callable(premark := getattr(analyzers, "run_fast_premark_noreturn", None)):
                    try:
                        premark(program, monitor)
                    except Exception:
                        _LOGGER.warning("FastFlowHelper premarkNoReturn 失败，继续分析", exc_info=True)
                result = self.pyghidra.analyze(program, monitor=monitor)
                if is_fast_like and _should_continue():
                    threads = _parallel_scan_threads()
                    if callable(tail_calls := getattr(analyzers, "run_fast_tail_calls", None)):
                        with self._phase_monitor(deadline=deadline, publish_monitor=publish_monitor, cancel_requested=cancel_requested) as tm:
                            try:
                                try:
                                    tail_calls(program, tm, threads=threads)
                                except TypeError:
                                    tail_calls(program, tm)
                            except Exception:
                                _LOGGER.warning("FastFlowHelper applyFastTailCalls 失败，继续分析", exc_info=True)
                    if _should_continue() and _auto_inline_outlined_enabled():
                        _maybe_mark_outlined_leaf_functions(program)
                    if _should_continue() and _is_aarch64_program(program):
                        with self._phase_monitor(deadline=deadline, publish_monitor=publish_monitor, cancel_requested=cancel_requested) as xm:
                            self._maybe_build_parallel_const_refs(program, xm, threads=threads, mirror_bin_path=mirror_bin_path, xref_cache_path=xref_cache_path)
                return result

        if plan is None or plan.runs_swift_demangler:
            with analyzers.swift_symbols_preloaded(program) as notes:
                log = self._monitored(work, publish_monitor, cancel_requested, deadline=deadline)
            log = "\n".join([log, *notes]) if log else "\n".join(notes)
        else:
            log = self._monitored(work, publish_monitor, cancel_requested, deadline=deadline)
        if plan is not None:
            analyzers.record_plan(program, plan)
            if plan.only is None and plan.profile in ("fast", "turbo") and _should_continue() and _is_aarch64_program(program) and _is_macho_program(program):
                try:
                    is_objc_pending = analyzers.read_state(program).get("objc_messages") == analyzers.OBJC_PENDING
                except Exception:
                    is_objc_pending = False
                if is_objc_pending:
                    self._maybe_run_parallel_objc_resolver(
                        program, threads=_parallel_scan_threads(), publish_monitor=publish_monitor,
                        cancel_requested=cancel_requested, deadline=deadline,
                    )
        return log

    def _maybe_run_parallel_objc_resolver(
        self, program: Any, *, threads: int, publish_monitor: Callable[[Any], None] | None = None,
        cancel_requested: Callable[[], bool] | None = None, deadline: float | None = None,
    ) -> bool:
        if not callable(resolve_fn := getattr(analyzers, "run_parallel_objc_resolver", None)):
            return False
        eff_deadline = monotonic() + self.analysis_timeout_seconds if deadline is None else deadline
        with self._phase_monitor(deadline=eff_deadline, publish_monitor=publish_monitor, cancel_requested=cancel_requested) as monitor:
            try:
                with _optional_subtransaction(program, "Resolve Objective-C messages (parallel)"):
                    stats = resolve_fn(program, threads, monitor)
                    cancelled = (callable(is_c := getattr(monitor, "isCancelled", None)) and bool(is_c())) or (cancel_requested is not None and cancel_requested())
                    if stats is not None and not cancelled:
                        scanned, applicable = int(stats.get("scanned_functions", 0)), stats.get("applicable")
                        if scanned > 0 or applicable is False:
                            analyzers.mark_objc_messages_resolved(program)
                            _LOGGER.info("Arm64ObjcParallelResolver 完成：解析 %d 处消息调用（扫描 %d 个函数，applicable=%s）", int(stats.get("resolved_calls", 0)), scanned, applicable)
                            return True
                        _LOGGER.info("Arm64ObjcParallelResolver 未覆盖任何函数（scanned_functions=%d，applicable=%s），保留按需 ObjC 解析状态", scanned, applicable)
                        return False
            except Exception:
                _LOGGER.warning("Arm64ObjcParallelResolver 执行失败，保留按需 ObjC 解析状态", exc_info=True)
        return False

    def run_analyzer_on(
        self, program: Any, name: str, body: Any, *, timeout_seconds: int,
        persist: Callable[[], None] | None = None, after: Callable[[Any], None] | None = None,
    ) -> str:
        self.ensure_started()
        monitor = self.pyghidra.task_monitor(timeout_seconds)
        try:
            return analyzers.run_analyzer(program, name, body, monitor, persist=persist, after=after)
        finally:
            monitor.cancel()

    def _resolve_objc_messages_status(
        self, program: Any, function: Any, *, timeout_seconds: int, persist: Callable[[], None] | None = None
    ) -> tuple[bool, bool]:
        self.ensure_started()
        monitor = self.pyghidra.task_monitor(timeout_seconds)
        try:
            return analyzers.resolve_objc_messages(program, function, monitor, persist=persist), False
        except Exception:
            entry = function.getEntryPoint() if hasattr(function, "getEntryPoint") else function
            _LOGGER.warning("按需解析函数 %s 的 Objective-C 消息失败，继续反编译", entry, exc_info=True)
            return False, True
        finally:
            monitor.cancel()

    def resolve_objc_messages(self, program: Any, function: Any, *, timeout_seconds: int, persist: Callable[[], None] | None = None) -> bool:
        return self._resolve_objc_messages_status(program, function, timeout_seconds=timeout_seconds, persist=persist)[0]

    def _check_monitor_terminal(self, monitor: Any, cancel_requested: Callable[[], bool] | None, deadline: float) -> None:
        if cancel_requested is not None and cancel_requested():
            raise AnalysisCancelled("自动分析已由客户端取消") from None
        if monitor.isCancelled() and monotonic() >= deadline:
            raise TimeoutError(f"Ghidra 自动分析超过 {self.analysis_timeout_seconds} 秒") from None

    def _monitored(
        self, work: Callable[[Any], str], publish_monitor: Callable[[Any], None] | None,
        cancel_requested: Callable[[], bool] | None, *, deadline: float | None = None,
    ) -> str:
        eff_deadline = monotonic() + self.analysis_timeout_seconds if deadline is None else deadline
        monitor = self.pyghidra.task_monitor(self.analysis_timeout_seconds)
        if publish_monitor is not None:
            publish_monitor(monitor)
        elif cancel_requested is not None and cancel_requested():
            monitor.cancel()
        try:
            log = work(monitor)
        except BaseException:
            self._check_monitor_terminal(monitor, cancel_requested, eff_deadline)
            raise
        self._check_monitor_terminal(monitor, cancel_requested, eff_deadline)
        return log if isinstance(log, str) else ""

    def program_context(
        self, binary: Path, *, project_location: Path | None, project_name: str | None,
        analyze: bool, import_options: ImportOptions | None = None,
    ) -> Any:
        extra: dict[str, Any] = {} if import_options is None else {"import_options": import_options}
        factory = getattr(self.pyghidra, "_program_context_factory", None) or self._modern_program_context
        return factory(binary, project_location=project_location, project_name=project_name, analyze=analyze, **extra)

    @contextmanager
    def _yield_existing_program(self, existing_context: Any, program: Any, *, analyze: bool = False) -> Iterator[Any]:
        try:
            if analyze:
                self.analyze(program)
            yield self._flat_api(program)
        except BaseException:
            if not existing_context.__exit__(*sys.exc_info()):
                raise
        else:
            existing_context.__exit__(None, None, None)

    @contextmanager
    def _modern_program_context(
        self, binary: Path, *, project_location: Path | None, project_name: str | None,
        analyze: bool, import_options: ImportOptions | None = None,
    ) -> Iterator[Any]:
        project = self.pyghidra.open_project(project_location or binary.parent, project_name or f"{binary.name}_ghidra", create=True)
        options = import_options or ImportOptions()
        program_name = f"{binary.name}{options.program_name_suffix}"
        try:
            existing_ctx = self.pyghidra.program_context(project, self._existing_program_path(project, program_name))
            try:
                program = existing_ctx.__enter__()
            except FileNotFoundError:
                pass
            else:
                with self._yield_existing_program(existing_ctx, program, analyze=analyze) as api:
                    yield api
                return
            close_source: Callable[[], None] = _noop
            if options.dyld_image is not None:
                source, close_source = self._open_dyld_image(binary, options.dyld_image)
            elif options.fat_slice is None:
                source = str(binary)
            else:
                source, close_source = self._open_slice_provider(binary, options.fat_slice.offset, options.fat_slice.size)
            try:
                builder = self.pyghidra.program_loader().source(source).project(project).name(program_name)
                if options.dyld_image is not None:
                    builder = builder.loaders(self._dyld_loader_class())
                    for opt in _DYLD_COMPONENT_OPTIONS:
                        builder = builder.addLoaderArg(opt, "true")
                if options.loader is not None:
                    builder = builder.loaders(options.loader)
                if options.language_id is not None:
                    builder = builder.language(options.language_id)
                if options.compiler_spec_id is not None:
                    builder = builder.compiler(options.compiler_spec_id)
                if options.base_address is not None:
                    builder = builder.addLoaderArg(_RAW_BINARY_BASE_ARG, options.base_address)
                results, consumer = builder.load(), self._new_consumer()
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

    def existing_project_context(self, *, project_location: Path, project_name: str) -> Any:
        factory = getattr(self.pyghidra, "_existing_project_context_factory", None) or self._open_existing_project_context
        return factory(project_location=project_location, project_name=project_name)

    @contextmanager
    def _open_existing_project_context(self, *, project_location: Path, project_name: str) -> Iterator[Any]:
        project = self.pyghidra.open_project(project_location, project_name, create=False)
        try:
            existing_ctx = self.pyghidra.program_context(project, self._existing_program_path(project, project_name))
            with self._yield_existing_program(existing_ctx, existing_ctx.__enter__()) as api:
                yield api
        finally:
            project.close()

    @staticmethod
    def _existing_program_path(project: Any, program_name: str) -> str:
        files = list(project.getProjectData().getRootFolder().getFiles())
        names = [str(f.getName()) for f in files]
        if program_name in names or not names:
            return f"/{program_name}"
        if len(names) == 1:
            return f"/{names[0]}"
        if "classes.dex" in names:
            return "/classes.dex"

        def _sort_key(df: Any) -> tuple[bool, int, str]:
            name = str(df.getName())
            meta = fn() if callable(fn := getattr(df, "getMetadata", None)) else None
            analysed = isinstance(meta, dict) and (str(meta.get("Analyzed", "")).lower() == "true" or str(meta.get("# of Functions", "0")) not in {"0", ""})
            return (not analysed, len(name), name)

        return f"/{sorted(files, key=_sort_key)[0].getName()}"

    def _flat_api(self, program: Any) -> Any:
        from ghidra.program.flatapi import FlatProgramAPI

        return FlatProgramAPI(program)

    def load_specs(self, binary: Path, fat_slice: FatSlice | None) -> list[dict[str, object]]:
        self.ensure_started()
        if (test_factory := getattr(self.pyghidra, "_load_specs_factory", None)) is not None:
            return test_factory(binary, fat_slice)
        from ghidra.app.util.opinion import LoaderService

        provider, close = self._open_file_provider(binary) if fat_slice is None else self._open_slice_provider(binary, fat_slice.offset, fat_slice.size)
        try:
            rows = [
                {
                    "loader": str(entry.getKey().getClass().getSimpleName()),
                    "loader_name": str(entry.getKey().getName()),
                    "language_id": None if (pair := spec.getLanguageCompilerSpec()) is None else str(pair.getLanguageID()),
                    "compiler_spec_id": None if pair is None else str(pair.getCompilerSpecID()),
                    "preferred": bool(spec.isPreferred()),
                    "image_base": f"0x{int(spec.getDesiredImageBase()) & (2**64 - 1):x}",
                }
                for entry in LoaderService.getAllSupportedLoadSpecs(provider).entrySet()
                for spec in entry.getValue()
            ]
        finally:
            close()
        return sorted(rows, key=lambda row: not row["preferred"])

    def _open_file_provider(self, binary: Path) -> tuple[Any, Callable[[], None]]:
        from ghidra.app.util.bin import FileByteProvider
        from ghidra.formats.gfilesystem import FileSystemService
        from java.io import File
        from java.nio.file import AccessMode

        file = File(str(binary))
        provider = FileByteProvider(file, FileSystemService.getInstance().getLocalFSRL(file), AccessMode.READ)
        return provider, provider.close

    def _open_slice_provider(self, binary: Path, offset: int, size: int) -> tuple[Any, Callable[[], None]]:
        from ghidra.app.util.bin import ByteProviderWrapper

        base, _ = self._open_file_provider(binary)
        wrapper = ByteProviderWrapper(base, offset, size)
        return wrapper, lambda: (wrapper.close(), base.close()) and None

    def _open_dyld_image(self, binary: Path, image: str) -> tuple[Any, Callable[[], None]]:
        from ghidra.file.formats.ios.dyldcache import DyldCacheFileSystem
        from ghidra.formats.gfilesystem import FileSystemService
        from java.io import File

        service = FileSystemService.getInstance()
        fs = service.mountSpecificFileSystem(service.getLocalFSRL(File(str(binary))), DyldCacheFileSystem.class_, self.pyghidra.task_monitor())
        if (entry := fs.lookup(image)) is None:
            fs.close()
            raise WorkspaceError(f"dyld_shared_cache 文件系统中没有镜像：{image}")
        return entry.getFSRL(), fs.close

    def _dyld_loader_class(self) -> Any:
        from ghidra.app.util.opinion import DyldCacheExtractLoader

        return DyldCacheExtractLoader.class_

    def _new_consumer(self) -> Any:
        from java.lang import Object

        return Object()

    def save(self, api: Any) -> None:
        api.getCurrentProgram().save("ghidra-mcp", self.pyghidra.task_monitor())


def file_sha256(path: Path) -> str:
    digest = sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _content_project_name(content_sha256: str, import_identity: str = "") -> str:
    return content_sha256[:24] if not import_identity else f"{content_sha256[:24]}-{sha256(import_identity.encode('utf-8')).hexdigest()[:8]}"


_PROGRAM_INSTANCE_LOCK = threading.RLock()
_PROGRAM_INSTANCE_WEAK: weakref.WeakKeyDictionary[Any, str] = weakref.WeakKeyDictionary()


def _ensure_program_instance_id(
    program: Any,
    *,
    write_in_tx: bool = False,
    persist: Callable[[], None] | None = None,
) -> str:
    """Return a stable concrete-instance UUID for ``program``, persisting into Ghidra options when requested."""
    if program is None:
        return "unknown"
    with _PROGRAM_INSTANCE_LOCK:
        opts = None
        if callable(get_opts := getattr(program, "getOptions", None)):
            try:
                opts = get_opts("ghidra-mcp")
            except Exception:
                opts = None
        persisted: str | None = None
        if opts is not None and callable(get_str := getattr(opts, "getString", None)):
            try:
                raw_val = get_str("program_instance_id", None)
                if isinstance(raw_val, str) and raw_val.strip():
                    persisted = raw_val.strip()
            except Exception:
                persisted = None
        attr_val = getattr(program, "_ghidra_mcp_instance_id", None)
        existing = persisted or (attr_val.strip() if isinstance(attr_val, str) and attr_val.strip() else None)
        if existing is None:
            try:
                existing = _PROGRAM_INSTANCE_WEAK.get(program)
            except TypeError:
                existing = None
        resolved = existing or uuid4().hex
        try:
            setattr(program, "_ghidra_mcp_instance_id", resolved)
        except Exception:
            try:
                _PROGRAM_INSTANCE_WEAK[program] = resolved
            except TypeError:
                pass
        if (
            persisted != resolved
            and opts is not None
            and callable(set_str := getattr(opts, "setString", None))
        ):
            if write_in_tx:
                set_str("program_instance_id", resolved)
            elif persist is not None and callable(getattr(program, "startTransaction", None)):
                with program_transaction(program, "Persist program instance id", persist=persist):
                    set_str("program_instance_id", resolved)
        return resolved


def _check_dyld(binary: Path, requested: ImportOptions | None) -> None:
    image = None if requested is None else requested.dyld_image
    if not dyld.is_dyld_cache(binary):
        if image is not None:
            raise dyld.DyldError("文件不是 dyld_shared_cache，不能使用 dyld_image")
        return
    if image is None:
        raise dyld.DyldError("该文件是 dyld_shared_cache，不能整体打开；先用 dyld_cache_images 列出镜像，再用 dyld_image 指定要打开的镜像")
    info = dyld.parse_cache(binary)
    if missing := dyld.missing_subcaches(binary.parent, binary.name, info):
        shown = ", ".join(missing[:8]) + (f" 等共 {len(missing)} 个" if len(missing) > 8 else "")
        raise dyld.DyldError(f"dyld_shared_cache 缺少子缓存文件：{shown}；请上传后传给 dyld_cache_images 的 subcache_file_ids，再重新 program_open")
    if image not in {path for path, _ in dyld.images(binary, info)}:
        raise dyld.DyldError(f"缓存中没有镜像 {image}；用 dyld_cache_images 的 contains 参数搜索准确的安装路径")


def _resolve_import_options(binary: Path, requested: ImportOptions | None) -> ImportOptions | None:
    _check_dyld(binary, requested)
    slices, wanted = read_fat_slices(binary), (None if requested is None else requested.fat_arch)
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
    __slots__ = ("_inner",)

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    def close(self) -> None:
        return None

    def close_underlying(self) -> None:
        if callable(close := getattr(self._inner, "close", None)):
            close()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


class ProgramWorkspace:
    def __init__(
        self, runtime: GhidraRuntime, *, project_location: Path | None = None, input_root: Path | None = None,
        prewarm_hook: Callable[[str], None] | None = None, prewarm_cancel_hook: Callable[[str], None] | None = None,
        close_hook: Callable[[str], None] | None = None, max_open_programs: int | None = None,
        program_idle_seconds: float | None = None, program_locks: ProgramLocks | None = None,
        is_analysis_active: Callable[[str], bool] | None = None, file_store: Any | None = None,
    ) -> None:
        self.runtime = runtime
        self.project_location = project_location.resolve() if project_location is not None else None
        self.input_root = input_root.resolve() if input_root is not None else None
        if self.project_location is not None:
            self.project_location.mkdir(parents=True, exist_ok=True)
        self._file_store, self._prewarm_hook, self._prewarm_cancel_hook, self._close_hook = file_store, prewarm_hook, prewarm_cancel_hook, close_hook
        self._programs: dict[str, _ProgramRecord] = {}
        self._explicitly_closed: set[str] = set()
        self._closing_program_ids: set[str] = set()
        self._lock, self._project_locks = RLock(), ProgramLocks()
        self._cache_limits = limits = CacheLimits.from_env()
        self._max_open_programs = max(0, limits.max_open_programs if max_open_programs is None else int(max_open_programs))
        self._program_idle_seconds = max(0.0, float(limits.program_idle_seconds if program_idle_seconds is None else program_idle_seconds))
        self._eviction_program_locks, self._is_analysis_active = program_locks, is_analysis_active
        self._tool_executor: Any | None = None
        self._control_executor: Any | None = None
        self._program_locks: ProgramLocks | None = program_locks
        self._program_guard: Callable[[str], None] | None = None
        self._program_reaper_lifecycle_lock = threading.Lock()
        self._program_evictions, self._program_reaper_stop, self._program_reaper = 0, threading.Event(), None
        self._decompiler_pool = GlobalDecompilerPool(max_total=limits.decompiler_pool_max, idle_seconds=limits.decompiler_idle_seconds, max_uses=limits.decompiler_max_uses)
        self._decompiler_pool.start_reaper()
        if self._program_idle_seconds > 0:
            self._start_program_reaper()
        self._artifact_cache = BoundedArtifactCache(max_bytes=limits.artifact_cache_max_mb * 1024 * 1024, idle_seconds=limits.artifact_idle_seconds)
        self._decompiler_pool._reap_hooks.append(self._artifact_cache.reap_expired)
        self.disk_cache_budget = DiskCacheBudget(self.project_location, max_bytes=limits.disk_index_max_gb * 1024**3, min_free_bytes=limits.disk_min_free_gb * 1024**3)
        decompile_cache.register_disk_cache_budget(self.project_location, self.disk_cache_budget)
        self._objc_metadata_cache: dict[str, _CachedObjcMetadata] = {}
        self._memory_mirrors: dict[str, memory_cache.MemoryMirror] = {}
        self._objc_resolve_skipped: set[str] = set()
        self._objc_pending_programs: set[str] = set()
        self._objc_resolved_entries: dict[str, set[str]] = {}
        self._seed_catalogs: dict[str, Any] = {}
        self._program_image_bases: dict[str, int | None] = {}
        self._program_analysis_profiles: dict[str, str | None] = {}
        self._materialized_seed_entries: dict[str, set[int]] = {}
        self._objc_build_locks: dict[str, RLock] = {}
        self._strings_build_locks: dict[str, RLock] = {}
        self._artifact_build_locks: tuple[RLock, ...] = tuple(RLock() for _ in range(64))
        self._artifact_inflight: dict[tuple[str, str], list[Any]] = {}
        self._objc_resolve_locks: dict[str, RLock] = {}
        self._search_index_locks: dict[str, RLock] = {}
        self._memory_mirror_locks: dict[str, RLock] = {}
        if callable(fn := getattr(self.runtime, "set_program_cache_paths_resolver", None)):
            fn(self._resolve_cache_paths_for_program)
        if callable(fn := getattr(self.runtime, "set_memory_mirror_materializer", None)):
            fn(self._materialize_memory_mirror_for_program)

    def set_prewarm_hooks(self, *, prewarm_hook: Callable[[str], None] | None = None, cancel_hook: Callable[[str], None] | None = None) -> None:
        self._prewarm_hook, self._prewarm_cancel_hook = prewarm_hook, cancel_hook

    def set_close_hook(self, close_hook: Callable[[str], None] | None) -> None:
        self._close_hook = close_hook

    def set_eviction_guards(self, *, program_locks: ProgramLocks | None = None, is_analysis_active: Callable[[str], bool] | None = None) -> None:
        self._eviction_program_locks, self._is_analysis_active = program_locks, is_analysis_active
        if program_locks is not None:
            self._program_locks = program_locks

    def bind_execution_gate(
        self,
        *,
        executor: Any | None = None,
        control_executor: Any | None = None,
        program_locks: ProgramLocks | None = None,
        program_guard: Callable[[str], None] | None = None,
    ) -> None:
        if executor is not None:
            self._tool_executor = executor
        if control_executor is not None:
            self._control_executor = control_executor
        if program_locks is not None:
            self._program_locks = program_locks
            if self._eviction_program_locks is None:
                self._eviction_program_locks = program_locks
        if program_guard is not None:
            self._program_guard = program_guard

    def set_file_store(self, file_store: Any | None) -> None:
        self._file_store = file_store

    def sweep_stale_project_locks(self) -> int:
        if self.project_location is None or not self.project_location.is_dir():
            return 0
        with self._lock:
            open_projects = {r.project_key[1] for r in self._programs.values() if r.project_key[0] == str(self.project_location)}
        removed = 0
        for pattern, suffix in (("*.lock", ".lock"), ("*.lock~", ".lock~")):
            for cand in self.project_location.glob(pattern):
                if cand.name.startswith(".") or not cand.is_file() or cand.name[: -len(suffix)] in open_projects:
                    continue
                try:
                    cand.unlink(missing_ok=True)
                    removed += 1
                except OSError:
                    _LOGGER.warning("清理遗留项目锁文件 %s 失败", cand.name, exc_info=True)
        if removed:
            _LOGGER.info("启动清理：已移除 %d 个遗留 Ghidra 项目锁文件", removed)
        return removed

    def _start_program_reaper(self, *, interval_seconds: float | None = None) -> None:
        with self._program_reaper_lifecycle_lock:
            with self._lock:
                existing = self._program_reaper
                existing_stop = self._program_reaper_stop
            if existing is not None and existing.is_alive():
                if existing_stop.is_set() and existing is not threading.current_thread():
                    existing.join(timeout=1.0)
                if existing.is_alive():
                    return
            stop_event = threading.Event()
            interval = min(60.0, max(5.0, self._program_idle_seconds / 4.0)) if interval_seconds is None else max(0.05, float(interval_seconds))

            def _loop(local_stop: threading.Event = stop_event) -> None:
                try:
                    ensure_context_class_loader()
                except Exception:
                    pass
                try:
                    while not local_stop.wait(interval):
                        if local_stop.is_set():
                            break
                        try:
                            self.reap_idle_programs()
                        except Exception:
                            _LOGGER.warning("后台空闲程序回收扫描异常", exc_info=True)
                finally:
                    try:
                        _detach_current_thread_from_jvm()
                    except Exception:
                        pass

            reaper = threading.Thread(target=_loop, name="ghidra-mcp-program-reaper", daemon=True)
            with self._lock:
                self._program_reaper_stop = stop_event
                self._program_reaper = reaper
            reaper.start()

    def _stop_program_reaper(self, *, timeout: float = 5.0) -> None:
        lifelock = getattr(self, "_program_reaper_lifecycle_lock", None)
        with (lifelock if lifelock is not None else self._lock):
            with self._lock:
                reaper = getattr(self, "_program_reaper", None)
                stop_event = getattr(self, "_program_reaper_stop", None)
            if stop_event is not None:
                stop_event.set()
            if reaper is not None and reaper.is_alive() and reaper is not threading.current_thread():
                reaper.join(timeout=max(0.0, float(timeout)))
            with self._lock:
                if getattr(self, "_program_reaper", None) is reaper and (reaper is None or not reaper.is_alive()):
                    self._program_reaper = None

    def _is_analysis_running(self, program_id: str) -> bool:
        if (check := self._is_analysis_active) is None:
            return False
        try:
            return bool(check(program_id))
        except Exception:
            return True

    def _is_program_busy_for_eviction(self, program_id: str) -> bool:
        return (self._eviction_program_locks is not None and self._eviction_program_locks.is_held(program_id)) or self._is_analysis_running(program_id)

    def _try_evict_program(self, program_id: str) -> bool:
        if self._is_program_busy_for_eviction(program_id):
            return False
        if (locks := self._eviction_program_locks) is not None:
            try:
                with locks.hold(program_id, timeout=0):
                    if self._is_analysis_active is not None and self._is_analysis_active(program_id):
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

    def _evict_candidates(
        self,
        candidates: list[tuple[float, str]],
        *,
        limit: int | None = None,
        cutoff: float | None = None,
        label: str,
        respect_stop: bool = False,
    ) -> int:
        evicted = 0
        for _, pid in candidates:
            if respect_stop and self._program_reaper_stop.is_set():
                break
            if limit is not None and evicted >= limit:
                break
            if cutoff is not None:
                with self._lock:
                    if (rec := self._programs.get(pid)) is None or rec.last_used > cutoff:
                        continue
            try:
                if self._try_evict_program(pid):
                    evicted += 1
            except WorkspaceError:
                continue
            except Exception:
                _LOGGER.warning("%s程序会话 %s 失败", label, pid, exc_info=True)
        return evicted

    def evict_lru_programs(self, *, reserve: int = 0) -> int:
        if self._max_open_programs <= 0:
            return 0
        with self._lock:
            cands = sorted(((r.last_used, pid) for pid, r in self._programs.items()), key=lambda x: x[0])
        needed = len(cands) + max(0, int(reserve)) - self._max_open_programs
        return self._evict_candidates(cands, limit=needed, label="LRU 驱逐") if needed > 0 else 0

    def reap_idle_programs(self, *, now: float | None = None) -> int:
        if self._program_idle_seconds <= 0:
            return 0
        cutoff = (monotonic() if now is None else now) - self._program_idle_seconds
        with self._lock:
            cands = sorted(((r.last_used, pid) for pid, r in self._programs.items() if r.last_used <= cutoff), key=lambda x: x[0])
        return self._evict_candidates(cands, cutoff=cutoff, label="空闲回收", respect_stop=True)

    def _enter_context_with_lock_retry(
        self, context_factory: Callable[[], Any], *, project_location: Path | None, project_name: str, project_key: tuple[str, str]
    ) -> tuple[Any, Any]:
        context = context_factory()
        try:
            return context, context.__enter__()
        except Exception as error:
            if not _is_project_lock_exception(error) or project_location is None:
                raise
            with self._lock:
                if any(r.project_key == project_key for r in self._programs.values()):
                    raise
            removed = _unlink_project_lock_files(project_location, project_name)
            _LOGGER.warning("打开项目 %s 遇到 LockException，已清理 %d 个遗留锁文件并重试一次", project_name, removed)
            retry = context_factory()
            return retry, retry.__enter__()

    @staticmethod
    def _run_hook(hook: Any, label: str, program_id: str) -> None:
        if callable(hook):
            try:
                hook(program_id)
            except Exception:
                _LOGGER.warning(label, program_id, exc_info=True)

    def _invoke_close_hook(self, program_id: str) -> None:
        self._run_hook(getattr(self, "_close_hook", None), "执行程序 %s 关闭回调失败", program_id)
        self._run_hook(getattr(getattr(self, "_triage_plugin", None), "clear_program", None), "清理程序 %s 的 triage_plugin 状态失败", program_id)

    @staticmethod
    def _is_program_analyzed(program: Any) -> bool:
        if program is None or not hasattr(program, "getOptions"):
            return False
        try:
            return analyzers.read_state(program)["analysis_profile"] is not None
        except Exception:
            return False

    def _invoke_prewarm(self, program_id: str) -> None:
        self._run_hook(self._prewarm_hook, "触发程序 %s 后台预热失败", program_id)

    def _invoke_prewarm_cancel(self, program_id: str) -> None:
        self._run_hook(self._prewarm_cancel_hook, "取消程序 %s 后台预热失败", program_id)

    def cancel_prewarm(self, program_id: str) -> None:
        self._invoke_prewarm_cancel(program_id)

    def _find_program_record(self, program: Any) -> tuple[str, _ProgramRecord] | None:
        with self._lock:
            records = list(self._programs.items())
        for pid, rec in records:
            if (cur := _program_of(rec.api)) is not None and (cur is program or cur == program):
                return pid, rec
        return None

    def _find_open_by_project_key(self, project_key: tuple[str, str]) -> OpenedProgram | None:
        for pid, rec in self._programs.items():
            if pid in self._closing_program_ids:
                continue
            if rec.project_key == project_key:
                rec.last_used = monotonic()
                return OpenedProgram(pid, True)
        return None

    def _resolve_cache_paths_for_program(self, program: Any) -> tuple[Path | None, Path | None]:
        return (self.memory_mirror_path(f[0]), self.xref_cache_path(f[0])) if (f := self._find_program_record(program)) is not None else (None, None)

    def _materialize_memory_mirror_for_program(self, program: Any) -> bool:
        if (found := self._find_program_record(program)) is None or not (blocks := _initialized_blocks(program)):
            return False
        target_id, rec = found
        bytes_api = _ValidatingBytesAdapter(rec.api) if callable(getattr(rec.api, "getBytes", None)) else rec.api
        return self.get_memory_mirror(target_id, bytes_api, blocks, _unsigned_bytes) is not None

    def _register_opened_program(
        self, program_id: str, binary: Path | None, context: Any, api: Any, project_key: tuple[str, str],
        fat_arch: str | None, source: dict[str, object] | None, name: str,
        *, force_prewarm: bool = False, materialize_mirror: bool = False,
    ) -> tuple[Any | None, bool]:
        current_program = _program_of(api)
        if current_program is not None:
            _ensure_program_instance_id(current_program)
        with self._lock:
            self._programs[program_id] = _ProgramRecord(binary, context, api, project_key, fat_arch, source, name=name)
            self._explicitly_closed.discard(program_id)
            self._program_image_bases[program_id] = _program_image_base_int(current_program)
        should_prewarm = force_prewarm
        if current_program is not None:
            self._refresh_objc_pending_state(program_id, current_program)
            if materialize_mirror:
                try:
                    self._materialize_memory_mirror_for_program(current_program)
                except Exception:
                    _LOGGER.debug("open 阶段预落盘 .mcp_mem.bin 失败（非致命）", exc_info=True)
            should_prewarm = should_prewarm or self._is_program_analyzed(current_program)
        return current_program, should_prewarm

    def open(self, binary_path: Path, **options: Any) -> str:
        return self.open_program(binary_path, **options).program_id

    def open_program(
        self, binary_path: Path, *, project_location: Path | None = None, analyze: bool = True,
        extra_root: Path | None = None, import_options: ImportOptions | None = None,
        content_sha256: str | None = None, client_name: str | None = None, source: dict[str, object] | None = None,
    ) -> OpenedProgram:
        binary = binary_path.resolve()
        if self.input_root is not None:
            allowed = [self.input_root, *([extra_root.resolve()] if extra_root is not None else [])]
            if not any(binary.is_relative_to(r) for r in allowed):
                _LOGGER.warning("输入路径 %s 超出允许的输入根目录 %s", binary, self.input_root)
                raise WorkspaceError("输入路径超出允许的输入根目录（GHIDRA_MCP_INPUT_ROOT）")
        if not binary.is_file():
            _LOGGER.warning("输入二进制不存在：%s", binary)
            shown = binary_path if client_name is None else client_name
            raise WorkspaceError(f"输入二进制不存在：{shown}")
        resolved = _resolve_import_options(binary, import_options)
        project_name = _content_project_name(content_sha256 or file_sha256(binary), "" if resolved is None else resolved.identity())
        effective_loc = project_location.resolve() if project_location is not None else self.project_location
        project_key = (str(effective_loc), project_name)
        with self._lock:
            if (reused := self._find_open_by_project_key(project_key)) is not None:
                return reused
        if self._max_open_programs > 0:
            self.evict_lru_programs(reserve=1)
        with self._project_locks.hold("/".join(project_key)):
            with self._lock:
                if (reused := self._find_open_by_project_key(project_key)) is not None:
                    return reused
            self.runtime.ensure_started()
            context, api = self._enter_context_with_lock_retry(
                lambda: self.runtime.program_context(binary, project_location=effective_loc, project_name=project_name, analyze=analyze, import_options=resolved),
                project_location=effective_loc, project_name=project_name, project_key=project_key,
            )
            try:
                if analyze:
                    if (cur_prog := _program_of(api)) is not None and callable(getattr(cur_prog, "startTransaction", None)):
                        with suppress(Exception):
                            with program_transaction(cur_prog, "Persist program instance id"):
                                _ensure_program_instance_id(cur_prog, write_in_tx=True)
                    self.runtime.save(api)
            except BaseException:
                context.__exit__(*sys.exc_info())
                raise
            if effective_loc is not None:
                program_id = sha256(project_name.encode("utf-8")).hexdigest()[:32]
                with self._lock:
                    if program_id in self._programs:
                        program_id = sha256(f"{effective_loc}:{project_name}".encode("utf-8")).hexdigest()[:32]
            else:
                program_id = uuid4().hex
            try:
                self._consume_decompile_seal(program_id, project_key, honour=False)
            except BaseException:
                context.__exit__(*sys.exc_info())
                raise
            session_source = source if source is not None else {"binary_path": str(binary_path)}
            session_fat_arch = None if resolved is None else resolved.fat_arch
            session_name = self._derive_program_name(_extract_program_name(_program_of(api)), session_source, project_name, binary_path=binary)
            _, should_prewarm = self._register_opened_program(
                program_id, binary, context, api, project_key, session_fat_arch, session_source, session_name,
                force_prewarm=bool(analyze), materialize_mirror=True,
            )
            try:
                self._extract_or_load_seed_catalog(program_id, binary)
            except Exception:
                _LOGGER.debug("open 阶段预提取 .mcp_seeds.json 失败（非致命）", exc_info=True)
            if effective_loc is not None:
                self._write_session_manifest(effective_loc, project_name, program_id=program_id, source=session_source, fat_arch=session_fat_arch, name=session_name)
            if should_prewarm:
                self._invoke_prewarm(program_id)
        return OpenedProgram(program_id, False)

    def _iter_manifests(self, *, require_gpr: bool = True, allow_dot_prefix: bool = True) -> Iterator[tuple[Path, str, str, dict[str, Any]]]:
        if self.project_location is None or not self.project_location.is_dir():
            return
        for manifest in sorted(self.project_location.glob("*.mcp_session.json")):
            try:
                data = json.loads(manifest.read_text(encoding="utf-8"))
            except Exception:
                continue
            pid, pname = data.get("program_id"), data.get("project_name")
            if not isinstance(pid, str) or not pid or not _valid_project_name(pname, allow_dot_prefix=allow_dot_prefix):
                continue
            if require_gpr and not (self.project_location / f"{pname}.gpr").is_file():
                continue
            yield manifest, pid, pname, data

    def resolve_program_id(self, program_id: str, *, include_restorable: bool = True) -> str:
        if not isinstance(program_id, str) or not program_id:
            return program_id
        with self._lock:
            if program_id in self._programs:
                return program_id
            open_ids = tuple(self._programs)
        if _PROGRAM_ID_PREFIX.fullmatch(program_id) is None:
            return program_id
        cands = {pid for pid in open_ids if pid.startswith(program_id)}
        if include_restorable:
            cands.update(pid for _, pid, _, _ in self._iter_manifests() if pid.startswith(program_id))
        matches = sorted(cands)
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            shown = _format_ambiguous_program_ids(matches, program_id)
            raise WorkspaceError(f"program_id 前缀 {program_id!r} 存在歧义，匹配到多个程序：{shown}；请提供更长的前缀或完整 32 位 program_id")
        return program_id

    def _resolve_open_id(self, program_id: str) -> str:
        return self.resolve_program_id(program_id, include_restorable=False)

    def _find_manifest_entry(self, program_id: str) -> tuple[str, Path] | None:
        return next(((pn, m) for m, pid, pn, _ in self._iter_manifests(require_gpr=False, allow_dot_prefix=False) if pid == program_id), None)

    def _find_restorable_manifest(self, program_id: str) -> tuple[str, dict[str, object] | None, str | None, str | None] | None:
        for _, pid, pname, data in self._iter_manifests(require_gpr=True):
            if pid == program_id:
                src = data.get("source") if isinstance(data.get("source"), dict) else None
                fat_arch = data.get("fat_arch") if isinstance(data.get("fat_arch"), str) else None
                raw_name = data.get("name")
                return pname, src, fat_arch, (raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None)
        return None

    def _restore_from_manifest(self, program_id: str, *, allow_explicitly_closed: bool) -> OpenedProgram:
        resolved_id = self.resolve_program_id(program_id, include_restorable=True)
        with self._lock:
            if (rec := self._programs.get(resolved_id)) is not None:
                rec.last_used = monotonic()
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
                if (rec := self._programs.get(resolved_id)) is not None:
                    rec.last_used = monotonic()
                    return OpenedProgram(resolved_id, True)
                if not allow_explicitly_closed and resolved_id in self._explicitly_closed:
                    raise WorkspaceError(f"程序会话不存在：{program_id}")
                if (reused := self._find_open_by_project_key(project_key)) is not None:
                    return reused
            self.runtime.ensure_started()
            try:
                context, api = self._enter_context_with_lock_retry(
                    lambda: self.runtime.existing_project_context(project_location=self.project_location, project_name=project_name),
                    project_location=self.project_location, project_name=project_name, project_key=project_key,
                )
            except FileNotFoundError as error:
                raise WorkspaceError(f"可恢复的程序会话不存在：{program_id}") from error
            try:
                self._consume_decompile_seal(resolved_id, project_key, honour=True)
            except BaseException:
                context.__exit__(*sys.exc_info())
                raise
            restored_name = self._derive_program_name(_extract_program_name(_program_of(api)) or manifest_name, source, project_name)
            _, should_prewarm = self._register_opened_program(resolved_id, None, context, api, project_key, fat_arch, source, restored_name)
            if should_prewarm:
                self._invoke_prewarm(resolved_id)
        return OpenedProgram(resolved_id, False)

    def restore_program(self, program_id: str) -> OpenedProgram:
        return self._restore_from_manifest(program_id, allow_explicitly_closed=True)

    def _try_auto_reopen(self, program_id: str) -> bool:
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

    def _derive_program_name(
        self, explicit_name: str | None, source: dict[str, object] | None, project_name: str, *, binary_path: Path | None = None
    ) -> str:
        if isinstance(explicit_name, str) and explicit_name.strip():
            return explicit_name.strip()
        if isinstance(source, dict):
            for key, cls in (("member", PurePosixPath), ("filename", PurePosixPath), ("binary_path", Path)):
                if isinstance(val := source.get(key), str) and val.strip() and (base := cls(val.strip()).name):
                    return base
            if isinstance(fid := source.get("file_id"), str) and fid.strip() and self._file_store is not None:
                try:
                    if isinstance(sname := getattr(self._file_store.get(fid.strip()), "name", None), str) and sname.strip():
                        return sname.strip()
                except Exception:
                    pass
        return binary_path.name if binary_path is not None and binary_path.name else project_name

    @staticmethod
    def _write_session_manifest(
        location: Path, project_name: str, *, program_id: str,
        source: dict[str, object] | None, fat_arch: str | None, name: str | None = None,
    ) -> None:
        safe_source = {k: v for k, v in source.items() if k != "binary_path"} if isinstance(source, dict) else None
        payload: dict[str, Any] = {
            "program_id": program_id, "project_name": project_name, "source": safe_source,
            **({"name": name.strip()} if isinstance(name, str) and name.strip() else {}),
            **({"fat_arch": fat_arch} if fat_arch is not None else {}),
        }
        tmp_path: Path | None = None
        try:
            fd, tmp_name = tempfile.mkstemp(dir=str(location), prefix=f".{project_name}.", suffix=".mcp_session.tmp")
            tmp_path = Path(tmp_name)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, separators=(",", ":"))
            os.replace(tmp_path, location / f"{project_name}.mcp_session.json")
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
            if (rec := self._programs.get(resolved_id)) is not None:
                rec.last_used = monotonic()
                return rec.api
            explicitly_closed = resolved_id in self._explicitly_closed
        if not explicitly_closed and self._try_auto_reopen(resolved_id):
            with self._lock:
                if (rec := self._programs.get(resolved_id)) is not None:
                    rec.last_used = monotonic()
                    return rec.api
        raise WorkspaceError(f"程序会话不存在：{program_id}")

    def contains(self, program_id: str) -> bool:
        with self._lock:
            if program_id in self._programs:
                return True
            return isinstance(program_id, str) and _PROGRAM_ID_PREFIX.fullmatch(program_id) is not None and sum(1 for p in self._programs if p.startswith(program_id)) == 1

    def list_open(self, parent_file_id: str | None = None, *, include_restorable: bool = False) -> list[dict[str, Any]]:
        def _matches(src: dict[str, object] | None) -> bool:
            return parent_file_id is None or (src is not None and src.get("member") is not None and src.get("file_id") == parent_file_id)

        with self._lock:
            snaps = [(pid, r.name, r.source, r.project_key[1], r.path, r.fat_arch) for pid, r in self._programs.items() if _matches(r.source)]
        active_ids = {pid for pid, *_ in snaps}
        items: list[dict[str, Any]] = [
            {
                "program_id": pid, "name": self._derive_program_name(cname, src, pname, binary_path=bpath), "source": src,
                **({"fat_arch": fa} if fa is not None else {}), **({"state": "active"} if include_restorable else {}),
            }
            for pid, cname, src, pname, bpath, fa in snaps
        ]
        if include_restorable:
            for _, pid, pname, data in self._iter_manifests(require_gpr=True):
                if pid in active_ids or not _matches(src := data.get("source") if isinstance(data.get("source"), dict) else None):
                    continue
                items.append({
                    "program_id": pid, "name": self._derive_program_name(data.get("name") if isinstance(data.get("name"), str) else None, src, pname),
                    "source": src, "state": "restorable", **({"fat_arch": data["fat_arch"]} if isinstance(data.get("fat_arch"), str) else {}),
                })
        return items

    def open_paths(self) -> set[str]:
        with self._lock:
            return {str(r.path) for r in self._programs.values() if r.path is not None}

    def source_of(self, program_id: str) -> dict[str, object] | None:
        resolved_id = self.resolve_program_id(program_id, include_restorable=True)
        with self._lock:
            if (rec := self._programs.get(resolved_id)) is not None:
                return rec.source
        if (found := self._find_restorable_manifest(resolved_id)) is not None:
            return found[1]
        raise WorkspaceError(f"程序会话不存在：{program_id}")

    def describe(self, program_id: str) -> dict[str, object]:
        program_id = self.resolve_program_id(program_id, include_restorable=True)
        program = self.get(program_id).getCurrentProgram()
        options = program.getOptions("Program Information")
        program_options = {n: str(options.getValueAsString(n)) for n in _PROGRAM_INFO_OPTIONS if options.contains(n)}
        created_with = program_options.get("Created With Ghidra Version")
        created_ver = _parse_version(created_with) if created_with is not None else None
        fm = fn() if callable(fn := getattr(program, "getFunctionManager", None)) else None
        return {
            "program_id": program_id, "source": self.source_of(program_id),
            "name": str(program.getName()), "language": str(program.getLanguageID()),
            "compiler": str(program.getCompilerSpec().getCompilerSpecID()),
            "image_base": str(program.getImageBase()), "format": str(program.getExecutableFormat()),
            "min_address": str(program.getMinAddress()), "max_address": str(program.getMaxAddress()),
            "function_count": int(fm.getFunctionCount()) if fm is not None else None,
            "source_languages": sorted(str(lang.getIdAsString()) for lang in program.getSourceLanguageIDs()),
            "swift_demangler_available": swift_demangler.demangler_available(),
            "created_with_ghidra_version": created_with,
            "reanalysis_recommended": created_ver is not None and created_ver < _MINIMUM_GHIDRA_VERSION,
            "program_options": program_options, **analyzers.read_state(program), "jvm_max_heap_mb": self.runtime.heap_max_mb(),
        }

    def binary_size_bytes(self, program_id: str) -> int | None:
        with self._lock:
            rec = self._programs.get(self._resolve_open_id(program_id))
        try:
            return rec.path.stat().st_size if rec is not None and rec.path is not None else None
        except OSError:
            return None

    def executable_code_bytes(self, program_id: str) -> int | None:
        with self._lock:
            rec = self._programs.get(self._resolve_open_id(program_id))
        if rec is None or (prog := _program_of(rec.api)) is None:
            return None
        try:
            return analyzers.executable_code_bytes(prog)
        except Exception:
            return None

    def _clear_program_state_locked(self, program_id: str) -> None:
        self._objc_pending_programs.discard(program_id)
        for tbl in (
            self._objc_resolved_entries,
            self._seed_catalogs,
            self._program_image_bases,
            self._program_analysis_profiles,
            self._materialized_seed_entries,
            self._objc_build_locks,
            self._strings_build_locks,
            self._objc_resolve_locks,
            self._memory_mirror_locks,
            self._search_index_locks,
        ):
            tbl.pop(program_id, None)

    def persist_program_instance_id(self, program_id: str) -> str:
        resolved_id = self._resolve_open_id(program_id)
        api = self.get(resolved_id)
        program = _program_of(api)
        if program is None:
            return "unknown"
        return _ensure_program_instance_id(
            program,
            persist=lambda: self.save(
                resolved_id,
                preserve_search_index=True,
                preserve_memory_mirror=True,
                preserve_decompilers=True,
                preserve_decompile_cache=True,
            ),
        )

    def close(self, program_id: str, *, evict: bool = False) -> None:
        from .tools import writes as _writes_mod

        resolved_id = self._resolve_open_id(program_id)
        with self._lock:
            try:
                project_key = self._programs[resolved_id].project_key
            except KeyError as error:
                raise WorkspaceError(f"程序会话不存在：{program_id}") from error
            self._closing_program_ids.add(resolved_id)
        try:
            with self._project_locks.hold("/".join(project_key)):
                with self._lock:
                    if (rec := self._programs.get(resolved_id)) is None:
                        if evict:
                            return
                        raise WorkspaceError(f"程序会话不存在：{program_id}")
                _writes_mod.flush_deferred_saves(self, resolved_id)
                is_dirty = bool(getattr(_program_of(rec.api), "isChanged", lambda: True)())
                if is_dirty:
                    self.invalidate_decompile_cache(resolved_id)
                preserve_idx = _writes_mod._cancel_deferred_save(self, resolved_id)
                _writes_mod.cancel_deferred_saves(self, resolved_id, wait_in_flight=True)
                if is_dirty:
                    for key in ("strings_index", "symbols_index", "functions_index", "memory_blocks_bytes"):
                        self._artifact_cache.pop_key((resolved_id, key))
                    if not preserve_idx:
                        self.invalidate_search_index(resolved_id)
                self._invoke_prewarm_cancel(resolved_id)
                self._invalidate_objc_caches(resolved_id, refresh_objc_state=False)
                if is_dirty:
                    self.runtime.save(rec.api)
                seal_path = self.decompile_cache_path(resolved_id)
                seal_gen = search_index.get_program_generation(resolved_id)
                with self._lock:
                    del self._programs[resolved_id]
                    if not evict:
                        self._explicitly_closed.add(resolved_id)
                    self._clear_program_state_locked(resolved_id)
                self._invoke_close_hook(resolved_id)
                rec.context.__exit__(None, None, None)
                if not is_dirty and seal_path is not None:
                    decompile_cache.seal_decompile_cache(seal_path, seal_gen)
        finally:
            with self._lock:
                self._closing_program_ids.discard(resolved_id)

    @staticmethod
    def _measure_path_bytes(target: Path) -> int:
        if target.is_symlink():
            return 0
        if target.is_dir():
            total = 0
            for root, _, files in os.walk(target, followlinks=False):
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
        from .tools.navigation import ToolInputError

        if not isinstance(program_id, str) or not program_id.strip():
            raise ToolInputError("program_id 不能为空字符串")
        try:
            resolved_id = self.resolve_program_id(program_id.strip(), include_restorable=True)
        except WorkspaceError as error:
            raise ToolInputError(str(error)) from error
        with self._lock:
            record = self._programs.get(resolved_id)
        if record is not None:
            project_key = record.project_key
        else:
            if (entry := self._find_manifest_entry(resolved_id)) is None or self.project_location is None:
                raise ToolInputError(f"程序会话不存在：{program_id}")
            project_key = (str(self.project_location), entry[0])
        if self._is_analysis_running(resolved_id):
            raise ToolInputError(f"程序 {program_id} 正在进行自动分析，无法删除；请先调用 analysis_cancel 取消分析并等待终态后再删除")
        if record is not None:
            if not force:
                raise ToolInputError("程序会话仍处于打开状态，请先 program(action='close') 或传 force=True 强制删除")
            self.close(resolved_id)

        loc_text, project_name = project_key
        removed_paths, project_failed_paths, freed_bytes = [], [], 0
        with self._project_locks.hold("/".join(project_key)):
            if self._is_analysis_running(resolved_id):
                raise ToolInputError(f"程序 {program_id} 正在进行自动分析，无法删除；请先调用 analysis_cancel 取消分析并等待终态后再删除")
            with self._lock:
                still_open = resolved_id in self._programs or any(i.project_key == project_key for i in self._programs.values())
            if still_open:
                raise ToolInputError("程序会话仍处于打开状态，请先 program(action='close') 或传 force=True 强制删除")
            from .tools import writes as _writes_mod

            _writes_mod.cancel_deferred_saves(self, resolved_id, wait_in_flight=True)
            self._invoke_prewarm_cancel(resolved_id)
            self._invalidate_objc_caches(resolved_id, refresh_objc_state=False)
            search_index.bump_program_generation(resolved_id)
            if loc_text and loc_text != "None" and _valid_project_name(project_name, allow_dot_prefix=False) and (loc := Path(loc_text)).is_dir():
                session_name = f"{project_name}.mcp_session.json"
                gpr_name = f"{project_name}.gpr"
                rep_name = f"{project_name}.rep"
                exact = {f"{project_name}{s}" for s in (".gpr", ".rep", ".lock", ".lock~", ".mcp_session.json")}
                prefix = f"{project_name}.mcp_"
                candidates = [
                    e for e in sorted(loc.iterdir(), key=lambda p: p.name)
                    if not e.name.startswith(".") and (e.name in exact or e.name.startswith(prefix))
                ]
                # Delete sidecars/locks first, then .rep, then .gpr, and .mcp_session.json last so if
                # .rep deletion fails, .gpr + manifest + patch journal stay intact and directly restorable.
                candidates.sort(
                    key=lambda p: (
                        3 if p.name == session_name else (2 if p.name == gpr_name else (1 if p.name == rep_name else 0)),
                        p.name,
                    )
                )
                for entry in candidates:
                    if project_failed_paths and entry.name in {gpr_name, session_name}:
                        continue
                    size = self._measure_path_bytes(entry)
                    try:
                        entry.unlink(missing_ok=True) if (entry.is_symlink() or not entry.is_dir()) else shutil.rmtree(entry)
                    except FileNotFoundError:
                        continue
                    except OSError:
                        _LOGGER.warning("删除程序 %s 的磁盘产物 %s 失败", resolved_id, entry.name, exc_info=True)
                        project_failed_paths.append(entry.name)
                        continue
                    removed_paths.append(entry.name)
                    freed_bytes += size
            if project_failed_paths:
                return {
                    "ok": False,
                    "program_id": resolved_id,
                    "deleted": False,
                    "partial_failure": True,
                    "status": "partial_delete_failure",
                    "error": "删除程序项目文件失败，已保留补丁回滚日志与可恢复现场",
                    "removed_paths": removed_paths,
                    "failed_paths": project_failed_paths,
                    "journal_preserved": True,
                    "freed_bytes": freed_bytes,
                }
            from .patch_journal import delete_program_journal_detailed

            journal_paths, journal_bytes, journal_failed_paths = delete_program_journal_detailed(self, resolved_id)
            removed_paths.extend(journal_paths)
            freed_bytes += journal_bytes
            with self._lock:
                self._explicitly_closed.discard(resolved_id)
                self._clear_program_state_locked(resolved_id)
                self._search_index_locks.pop(resolved_id, None)
            if record is None:
                self._invoke_close_hook(resolved_id)
            if journal_failed_paths:
                return {
                    "ok": False,
                    "program_id": resolved_id,
                    "deleted": False,
                    "partial_failure": True,
                    "status": "partial_delete_failure",
                    "error": "程序项目文件已删除，但清理补丁日志失败",
                    "removed_paths": removed_paths,
                    "failed_paths": journal_failed_paths,
                    "journal_preserved": True,
                    "freed_bytes": freed_bytes,
                }
        return {"program_id": resolved_id, "deleted": True, "removed_paths": removed_paths, "freed_bytes": freed_bytes}

    def _refresh_objc_pending_state(self, program_id: str, program: Any) -> None:
        try:
            state = analyzers.read_state(program)
            is_pending, profile = state["objc_messages"] == analyzers.OBJC_PENDING, state.get("analysis_profile")
        except Exception:
            is_pending, profile = False, None
        with self._lock:
            if program_id not in self._programs:
                self._objc_pending_programs.discard(program_id)
                self._program_analysis_profiles.pop(program_id, None)
                return
            self._program_analysis_profiles[program_id] = profile
            (self._objc_pending_programs.add if is_pending else self._objc_pending_programs.discard)(program_id)

    def _invalidate_objc_caches(self, program_id: str, *, refresh_objc_state: bool = True) -> None:
        self._dispose_decompilers(program_id)
        self._close_memory_mirror(program_id)
        self._artifact_cache.clear_program(program_id)
        with self._lock:
            cached = self._objc_metadata_cache.pop(program_id, None)
            self._objc_resolve_skipped.discard(program_id)
            self._objc_resolved_entries.pop(program_id, None)
            record = self._programs.get(program_id) if refresh_objc_state else None
        if cached is not None:
            try:
                cached.close_underlying()
            except Exception:
                _LOGGER.warning("释放程序 %s 的 ObjC 元数据缓存失败", program_id, exc_info=True)
        if record is not None and (cur := _program_of(record.api)) is not None:
            self._refresh_objc_pending_state(program_id, cur)
            if self._is_program_analyzed(cur):
                self._invoke_prewarm(program_id)

    def _dispose_decompilers(self, program_id: str) -> None:
        self._decompiler_pool.dispose_program(program_id)

    def _flush_decompilers(self, program_id: str) -> None:
        pool, extracted = self._decompiler_pool, []
        with pool._lock:
            for key in [k for k in pool._by_key if k[0] == program_id]:
                for eid in pool._by_key.pop(key, []):
                    if (entry := pool._idle.pop(eid, None)) is not None:
                        extracted.append((key, entry.decompiler))
        if not extracted:
            return
        to_dispose: list[Any] = []
        for (_, max_ins), dec in extracted:
            if not callable(flush_fn := getattr(dec, "flushCache", None)):
                to_dispose.append(dec)
                continue
            try:
                flush_fn()
            except Exception:
                _LOGGER.warning("刷新池化 DecompInterface 缓存失败，回退释放子进程", exc_info=True)
                to_dispose.append(dec)
            else:
                with self._lock:
                    still_open = program_id in self._programs
                pool.return_idle(program_id, max_ins, dec) if still_open else to_dispose.append(dec)
        if to_dispose:
            with pool._lock:
                for dec in to_dispose:
                    pool._use_counts.pop(id(dec), None)
            pool._safe_dispose(to_dispose)

    def checkout_decompiler(self, program_id: str, max_instructions: int | None = None, *, timeout: float | None = None) -> Any | None:
        return self._decompiler_pool.checkout(self._resolve_open_id(program_id), max_instructions, timeout=timeout)

    def checkin_decompiler(self, program_id: str, max_instructions: int | None, decompiler: Any) -> bool:
        program_id = self._resolve_open_id(program_id)
        with self._lock:
            if program_id not in self._programs:
                self._decompiler_pool.release_slot(None)
                return False
        return self._decompiler_pool.checkin(program_id, max_instructions, decompiler)

    def release_decompiler_slot(self, decompiler: Any | None = None) -> None:
        self._decompiler_pool.release_slot(decompiler)

    def _sidecar_path(self, program_id: str, suffix: str) -> Path | None:
        with self._lock:
            rec = self._programs.get(self._resolve_open_id(program_id))
        return None if (rec is None or not rec.project_key[0] or rec.project_key[0] == "None") else Path(rec.project_key[0]) / f"{rec.project_key[1]}{suffix}"

    def search_index_path(self, program_id: str) -> Path | None:
        return self._sidecar_path(program_id, ".mcp_index.sqlite3")

    def decompile_cache_path(self, program_id: str) -> Path | None:
        return self._sidecar_path(program_id, ".mcp_decomp.sqlite3")

    def _fail_closed_invalidate_decompile_path(self, decomp_path: Path) -> None:
        try:
            had_db = (
                decomp_path.exists()
                or decomp_path.is_symlink()
                or Path(f"{decomp_path}-wal").exists()
                or Path(f"{decomp_path}-shm").exists()
            )
        except OSError:
            had_db = True
        if not decompile_cache.invalidate_decompile_cache(decomp_path) and had_db:
            if not decompile_cache.quarantine_decompile_cache(decomp_path):
                raise WorkspaceError(
                    "无法失效或隔离程序的磁盘反编译缓存，拒绝继续提交可能导致陈旧缓存重新生效的保存"
                )

    def _consume_decompile_seal(
        self,
        program_id: str,
        project_key: tuple[str, str],
        *,
        honour: bool,
    ) -> None:
        loc, name = project_key
        if not loc or loc == "None" or not name:
            return
        decomp_path = Path(loc) / f"{name}.mcp_decomp.sqlite3"
        try:
            has_any = (
                decomp_path.exists()
                or decomp_path.is_symlink()
                or Path(f"{decomp_path}-wal").exists()
                or Path(f"{decomp_path}-shm").exists()
            )
        except OSError:
            has_any = True
        if not has_any:
            return
        if honour:
            floor = decompile_cache.consume_decompile_seal(decomp_path)
            if floor is not None:
                search_index.seed_program_generation(program_id, floor)
                return
        self._fail_closed_invalidate_decompile_path(decomp_path)

    def invalidate_decompile_cache(self, program_id: str) -> None:
        program_id = self._resolve_open_id(program_id)
        self._artifact_cache.clear_prefix(program_id, "decompile:")
        if (decomp_path := self.decompile_cache_path(program_id)) is not None:
            self._fail_closed_invalidate_decompile_path(decomp_path)

    def memory_mirror_path(self, program_id: str) -> Path | None:
        return self._sidecar_path(program_id, ".mcp_mem.bin")

    def xref_cache_path(self, program_id: str) -> Path | None:
        return self._sidecar_path(program_id, ".mcp_xrefs.bin")

    def seed_catalog_path(self, program_id: str) -> Path | None:
        return self._sidecar_path(program_id, ".mcp_seeds.json")

    def _cache_seed_catalog(self, program_id: str, catalog: Any, path: Path | None = None) -> Any:
        with self._lock:
            if program_id in self._programs:
                self._seed_catalogs[program_id] = catalog
        if path is not None:
            self.disk_cache_budget.touch(path)
        return catalog

    def _program_image_base_for(self, program_id: str) -> int | None:
        with self._lock:
            if program_id in self._program_image_bases:
                return self._program_image_bases[program_id]
            rec = self._programs.get(program_id)
        if rec is None:
            return None
        base = _program_image_base_int(_program_of(rec.api))
        with self._lock:
            if program_id in self._programs:
                self._program_image_bases[program_id] = base
        return base

    def _extract_or_load_seed_catalog(self, program_id: str, binary: Path) -> Any | None:
        if (seed_mod := _import_seed_catalog()) is None:
            return None
        try:
            st = binary.stat()
        except OSError:
            return None
        ghidra_base = self._program_image_base_for(program_id)
        seed_path = self.seed_catalog_path(program_id)
        if seed_path is not None and seed_path.is_file():
            try:
                existing = seed_mod.load_seed_catalog(seed_path)
            except Exception:
                existing = None
            if existing is not None and getattr(existing, "file_size", None) == st.st_size and getattr(existing, "file_mtime_ns", None) == st.st_mtime_ns:
                rebased = _rebase_seed_catalog(existing, ghidra_base)
                if rebased is not existing:
                    try:
                        seed_mod.save_seed_catalog(rebased, seed_path)
                    except Exception:
                        _LOGGER.debug("持久化重定位后的 %s 失败（非致命）", seed_path, exc_info=True)
                return self._cache_seed_catalog(program_id, rebased, seed_path)
        try:
            catalog = seed_mod.extract_seed_catalog(binary)
        except Exception:
            _LOGGER.debug("提取二进制 %s 的种子函数目录失败（非致命）", binary, exc_info=True)
            return None
        if catalog is None:
            return None
        catalog = _rebase_seed_catalog(catalog, ghidra_base)
        if seed_path is not None:
            try:
                seed_mod.save_seed_catalog(catalog, seed_path)
                self.disk_cache_budget.touch(seed_path)
            except Exception:
                _LOGGER.debug("持久化 %s 失败（非致命）", seed_path, exc_info=True)
        return self._cache_seed_catalog(program_id, catalog)

    def load_seed_catalog(self, program_id: str) -> Any | None:
        from .server import in_busy_bypass

        program_id = self._resolve_open_id(program_id)
        with self._lock:
            cached, rec = self._seed_catalogs.get(program_id), self._programs.get(program_id)
            has_cached_base = program_id in self._program_image_bases
            cached_base = self._program_image_bases.get(program_id)
        if has_cached_base or in_busy_bypass():
            ghidra_base = cached_base
        else:
            ghidra_base = _program_image_base_int(_program_of(rec.api)) if rec is not None else None
            if rec is not None:
                with self._lock:
                    if program_id in self._programs:
                        self._program_image_bases[program_id] = ghidra_base
        seed_path = self.seed_catalog_path(program_id)
        if cached is not None:
            rebased = _rebase_seed_catalog(cached, ghidra_base)
            if rebased is not cached:
                self._cache_seed_catalog(program_id, rebased, seed_path if (seed_path is not None and seed_path.is_file()) else None)
                if seed_path is not None and seed_path.is_file() and (seed_mod := _import_seed_catalog()) is not None:
                    try:
                        seed_mod.save_seed_catalog(rebased, seed_path)
                    except Exception:
                        _LOGGER.debug("更新重定位种子目录 %s 失败（非致命）", seed_path, exc_info=True)
                return rebased
            if seed_path is not None and seed_path.is_file():
                self.disk_cache_budget.touch(seed_path)
            return cached
        if (seed_mod := _import_seed_catalog()) is None:
            return None
        cands = [seed_path] if seed_path is not None else []
        if rec is not None and rec.project_key[0] and rec.project_key[0] != "None" and callable(helper := getattr(seed_mod, "seed_catalog_path", None)):
            if (alt := helper(Path(rec.project_key[0]) / f"{rec.project_key[1]}.rep")) not in cands:
                cands.append(alt)
        for path in cands:
            if path.is_file():
                try:
                    if (catalog := seed_mod.load_seed_catalog(path)) is not None:
                        rebased = _rebase_seed_catalog(catalog, ghidra_base)
                        if rebased is not catalog:
                            try:
                                seed_mod.save_seed_catalog(rebased, path)
                            except Exception:
                                _LOGGER.debug("更新重定位种子目录 %s 失败（非致命）", path, exc_info=True)
                        return self._cache_seed_catalog(program_id, rebased, path)
                except Exception:
                    pass
        return None

    def needs_seed_materialization(self, program_id: str, address: str | None = None) -> bool:
        program_id = self._resolve_open_id(program_id)
        with self._lock:
            rec = self._programs.get(program_id)
            if rec is None:
                return False
            profile, materialized = self._program_analysis_profiles.get(program_id), self._materialized_seed_entries.get(program_id, ())
        if profile == "full" or (catalog := self.load_seed_catalog(program_id)) is None:
            return False
        if address is None:
            return True
        seed = catalog.lookup_enclosing(addr_int) if (addr_int := _parse_addr_int(address)) is not None else None
        if seed is None or seed.entry in materialized:
            return False
        return _is_seed_addr_executable(rec.api, addr_int) and _is_seed_addr_executable(rec.api, int(seed.entry))

    def materialize_seed_function(self, program_id: str, addr_int: int) -> Any | None:
        program_id = self.resolve_program_id(program_id, include_restorable=True)
        seed = catalog.lookup_enclosing(addr_int) if (catalog := self.load_seed_catalog(program_id)) is not None else None
        if seed is None:
            return None
        api = self.get(program_id)
        program = api.getCurrentProgram()
        if not _is_seed_addr_executable(api, int(seed.entry)):
            _LOGGER.debug("拒绝物化种子函数 0x%x：入口不在已初始化可执行内存段中", seed.entry)
            return None
        if (entry_addr := _resolve_entry_address(api, program, seed.entry)) is None:
            return None
        if (existing := program.getFunctionManager().getFunctionContaining(entry_addr)) is not None:
            with self._lock:
                self._materialized_seed_entries.setdefault(program_id, set()).add(seed.entry)
            return existing
        if program.getListing().getDefinedDataContaining(entry_addr) is not None:
            _LOGGER.debug("拒绝物化种子函数 0x%x：入口处存在已定义数据", seed.entry)
            return None
        with program_transaction(program, f"Materialize seed function at 0x{seed.entry:x}"):
            created = _run_materialize_commands(program, entry_addr)
        if created is None:
            return None
        with self._lock:
            self._materialized_seed_entries.setdefault(program_id, set()).add(seed.entry)
        self._artifact_cache.pop_key((program_id, "functions_index"))
        self.invalidate_decompile_cache(program_id)
        search_index.bump_program_generation(program_id)
        upsert_fn = getattr(search_index, "upsert_function", None) or getattr(search_index, "insert_function", None)
        if (db_path := self.search_index_path(program_id)) is not None and db_path.is_file() and callable(upsert_fn):
            with self.search_index_lock(program_id):
                try:
                    upsert_fn(
                        db_path, str(created.getEntryPoint()), str(created.getName()),
                        str(created.getSignature()) if hasattr(created, "getSignature") else "",
                        bool(created.isExternal()) if hasattr(created, "isExternal") else False,
                        bool(created.isThunk()) if hasattr(created, "isThunk") else False,
                    )
                except Exception:
                    _LOGGER.debug("增量更新物化函数 SQLite 索引失败（非致命）", exc_info=True)
        return created

    def active_disk_cache_paths(self) -> list[Path]:
        with self._lock:
            records = list(self._programs.values())
        return [Path(loc) / f"{proj}{s}" for r in records for loc, proj in (r.project_key,) if loc and loc != "None" for s in _SIDECAR_SUFFIXES]

    def search_index_lock(self, program_id: str) -> RLock:
        program_id = self._resolve_open_id(program_id)
        with self._lock:
            return self._search_index_locks.setdefault(program_id, RLock())

    def _close_memory_mirror(self, program_id: str) -> None:
        with self._lock:
            mirror = self._memory_mirrors.pop(program_id, None)
        if mirror is not None:
            mirror.close()

    def _load_memory_mirror(self, program_id: str, opener: Callable[[Path], memory_cache.MemoryMirror | None]) -> memory_cache.MemoryMirror | None:
        program_id = self._resolve_open_id(program_id)
        if (bin_path := self.memory_mirror_path(program_id)) is None:
            return None

        def _existing() -> memory_cache.MemoryMirror | None:
            with self._lock:
                ex = self._memory_mirrors.get(program_id)
            if ex is None or not ex.bin_path.is_file():
                return None
            self.disk_cache_budget.touch(bin_path)
            return ex

        if (ex := _existing()) is not None:
            return ex
        with self._lock:
            mirror_lock = self._memory_mirror_locks.setdefault(program_id, RLock())
        with mirror_lock:
            if (ex := _existing()) is not None:
                return ex
            if (mirror := opener(bin_path)) is None:
                return None
            with self._lock:
                if program_id in self._programs:
                    self._memory_mirrors[program_id] = mirror
                    return mirror
            mirror.close()
            return None

    def get_existing_memory_mirror(self, program_id: str) -> memory_cache.MemoryMirror | None:
        return self._load_memory_mirror(program_id, lambda p: memory_cache.open_existing_memory_mirror(p, disk_budget=self.disk_cache_budget))

    def has_existing_memory_mirror(self, program_id: str) -> bool:
        program_id = self._resolve_open_id(program_id)
        if (bin_path := self.memory_mirror_path(program_id)) is None:
            return False
        with self._lock:
            if (ex := self._memory_mirrors.get(program_id)) is not None and ex.bin_path.is_file():
                return True
        return bin_path.is_file() and memory_cache._meta_path_for(bin_path).is_file()

    def get_memory_mirror(self, program_id: str, api: Any, blocks: list[Any], unsigned_bytes_fn: Any) -> memory_cache.MemoryMirror | None:
        return self._load_memory_mirror(
            program_id,
            lambda p: memory_cache.build_or_open_memory_mirror(
                p, api, blocks, unsigned_bytes_fn,
                disk_budget=self.disk_cache_budget,
                protected_paths=self.active_disk_cache_paths,
            ),
        )

    def mark_memory_mirror_dirty(self, program_id: str) -> None:
        program_id = self._resolve_open_id(program_id)
        if (bin_path := self.memory_mirror_path(program_id)) is not None and bin_path.is_file():
            memory_cache.mark_memory_mirror_dirty(bin_path)

    def clear_memory_mirror_dirty(self, program_id: str) -> None:
        program_id = self._resolve_open_id(program_id)
        if (bin_path := self.memory_mirror_path(program_id)) is not None:
            memory_cache.clear_memory_mirror_dirty(bin_path)

    def patch_memory_mirror(self, program_id: str, block_start_text: str, offset_in_block: int, data: bytes) -> bool:
        program_id = self._resolve_open_id(program_id)
        self._artifact_cache.clear_prefix(program_id, "const_prop_index:")
        if (bin_path := self.memory_mirror_path(program_id)) is None or not bin_path.is_file():
            return True
        with self._lock:
            mirror_lock = self._memory_mirror_locks.setdefault(program_id, RLock())
        with mirror_lock:
            return memory_cache.patch_memory_mirror(bin_path, block_start_text, offset_in_block, data)

    def invalidate_memory_mirror(self, program_id: str) -> None:
        program_id = self._resolve_open_id(program_id)
        self._close_memory_mirror(program_id)
        if (bin_path := self.memory_mirror_path(program_id)) is not None:
            memory_cache.remove_memory_mirror_files(bin_path)

    def invalidate_search_index(self, program_id: str) -> None:
        program_id = self._resolve_open_id(program_id)
        search_index.bump_program_generation(program_id)
        if (path := self.search_index_path(program_id)) is not None:
            with self.search_index_lock(program_id):
                search_index.invalidate_index(path)
                for sfx in ("-wal", "-shm", ""):
                    try:
                        Path(f"{path}{sfx}").unlink(missing_ok=True)
                    except OSError:
                        pass

    def invalidate_xref_cache(self, program_id: str) -> None:
        if (xref_path := self.xref_cache_path(self._resolve_open_id(program_id))) is not None:
            try:
                from . import xref_cache as _xref_cache

                _xref_cache.remove_xref_cache_file(xref_path)
            except Exception:
                try:
                    xref_path.unlink(missing_ok=True)
                except OSError:
                    pass

    def cache_stats(self) -> dict[str, Any]:
        with self._lock:
            mirrors = list(self._memory_mirrors.values())
            objc_cached, open_programs, evictions = len(self._objc_metadata_cache), len(self._programs), self._program_evictions
        return {
            "programs": {"open": open_programs, "max_open": self._max_open_programs, "idle_seconds": int(self._program_idle_seconds), "evictions": evictions},
            "decompiler_pool": self._decompiler_pool.stats(),
            "artifact_cache": self._artifact_cache.stats(),
            "mmap_cache": {"mapped_programs": len(mirrors), "total_mb": round(sum(m.total_bytes for m in mirrors) / (1024 * 1024), 2)},
            "objc_metadata_programs": objc_cached,
            "disk_cache": self.disk_cache_budget.stats(),
        }

    @contextmanager
    def _artifact_key_lock(self, key: tuple[str, str]) -> Iterator[None]:
        stripe = self._artifact_build_locks[hash(key) % len(self._artifact_build_locks)]
        with stripe:
            slot = self._artifact_inflight.setdefault(key, [RLock(), 0])
            slot[1] += 1
        try:
            with slot[0]:
                yield
        finally:
            with stripe:
                slot[1] -= 1
                if slot[1] == 0:
                    self._artifact_inflight.pop(key, None)

    def cached_artifact(self, program_id: str, key: str, loader: Callable[[], Any]) -> Any:
        program_id = self._resolve_open_id(program_id)
        cache_key = (program_id, key)
        if (res := self._artifact_cache.get(cache_key))[0]:
            return res[1]
        with self._artifact_key_lock(cache_key):
            if (res := self._artifact_cache.get(cache_key))[0]:
                return res[1]
            value = loader()
            with self._lock:
                still_open = program_id in self._programs
            if still_open:
                self._artifact_cache.put(cache_key, value)
            return value

    def cached_objc_metadata(self, program: Any, loader: Callable[[Any], Any]) -> Any:
        if (found := self._find_program_record(program)) is None:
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

    def cached_strings(self, program_id: str, loader: Callable[[], tuple[dict[str, object], ...]]) -> tuple[dict[str, object], ...]:
        return self.cached_artifact(program_id, "strings_index", loader)

    def save(
        self, program_id: str, *, preserve_search_index: bool = False, preserve_memory_mirror: bool = False,
        preserve_decompilers: bool = False, preserve_decompile_cache: bool = False, dispose_decompilers: bool = False,
    ) -> None:
        from .tools import writes as _writes_mod

        program_id = self.resolve_program_id(program_id, include_restorable=True)
        prev_preserve = _writes_mod._cancel_deferred_save(self, program_id)
        preserve_search_index = preserve_search_index and prev_preserve
        api = self.get(program_id)
        if dispose_decompilers:
            self._dispose_decompilers(program_id)
        elif not preserve_decompilers:
            self._flush_decompilers(program_id)
        if not preserve_decompile_cache:
            self.invalidate_decompile_cache(program_id)
        for key in ("strings_index", "symbols_index", "functions_index", "memory_blocks_bytes"):
            self._artifact_cache.pop_key((program_id, key))
        if not preserve_search_index:
            self.invalidate_search_index(program_id)
        if not preserve_memory_mirror:
            self._artifact_cache.clear_prefix(program_id, "const_prop_index:")
            self.invalidate_memory_mirror(program_id)
        self.runtime.save(api)

    def save_after_rename(
        self,
        program_id: str,
        *,
        address: str,
        old_name: str,
        new_name: str,
        is_function: bool,
        signature: str | None = None,
    ) -> None:
        program_id = self.resolve_program_id(program_id, include_restorable=True)
        synced = True
        mutated_index = False
        if (db_path := self.search_index_path(program_id)) is not None and db_path.is_file():
            with self.search_index_lock(program_id):
                synced = (
                    search_index.update_function_name(db_path, address, new_name, signature=signature)
                    if is_function
                    else search_index.update_symbol_name(db_path, address, old_name, new_name)
                )
                mutated_index = True
        try:
            self.save(program_id, preserve_search_index=synced, preserve_memory_mirror=True)
        except BaseException:
            if mutated_index:
                with suppress(Exception):
                    self.invalidate_search_index(program_id)
            raise

    def analyze(self, program_id: str, *, plan: AnalysisPlan | None = None) -> None:
        program_id = self.resolve_program_id(program_id, include_restorable=True)
        program = self.get(program_id).getCurrentProgram()
        self._invalidate_objc_caches(program_id, refresh_objc_state=False)
        self.invalidate_decompile_cache(program_id)
        self.invalidate_search_index(program_id)
        self.invalidate_xref_cache(program_id)
        if plan is not None:
            self.runtime.analyze(program, plan=plan, mirror_bin_path=self.memory_mirror_path(program_id), xref_cache_path=self.xref_cache_path(program_id))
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

    def run_analyzer(self, program_id: str, name: str, function_addresses: list[Any], *, timeout_seconds: int) -> dict[str, object]:
        from ghidra.program.model.address import AddressSet

        program_id = self.resolve_program_id(program_id, include_restorable=True)
        program, body = self.get(program_id).getCurrentProgram(), AddressSet()
        for fn in function_addresses:
            body.add(fn.getBody())

        def remember(target: Any) -> None:
            for fn in function_addresses:
                analyzers.remember_objc_resolved(target, fn.getEntryPoint())

        log = self.runtime.run_analyzer_on(
            program, name, body, timeout_seconds=timeout_seconds,
            persist=lambda: self.save(program_id), after=remember if name == analyzers.OBJC_MESSAGE_ANALYZER else None,
        )
        self._invalidate_objc_caches(program_id)
        if name == analyzers.OBJC_MESSAGE_ANALYZER:
            with self._lock:
                if program_id in self._objc_pending_programs:
                    rset = self._objc_resolved_entries.setdefault(program_id, set())
                    rset.update(n for fn in function_addresses if (n := _normalize_addr_key(fn.getEntryPoint())) is not None)
        return {"analyzer": name, "functions": len(function_addresses), "log_tail": log[-2000:]}

    def needs_objc_resolve(self, program_id: str, address: str | None = None) -> bool:
        program_id = self._resolve_open_id(program_id)
        with self._lock:
            if program_id not in self._programs or program_id in self._objc_resolve_skipped or program_id not in self._objc_pending_programs:
                return False
            if address is not None and (norm := _normalize_addr_key(address)) is not None and norm in self._objc_resolved_entries.get(program_id, ()):
                return False
            return True

    def resolve_objc_messages(self, program_id: str, function: Any, *, timeout_seconds: int) -> bool:
        program_id = self.resolve_program_id(program_id, include_restorable=True)
        entry_text = str(function.getEntryPoint()) if hasattr(function, "getEntryPoint") else None
        norm_entry = _normalize_addr_key(entry_text)
        with self._lock:
            if norm_entry is not None and norm_entry in self._objc_resolved_entries.get(program_id, ()):
                return True
        program = self.get(program_id).getCurrentProgram()
        with self._lock:
            if program_id in self._objc_resolve_skipped:
                return analyzers.objc_messages_resolved_for(program, function)
            resolve_lock = self._objc_resolve_locks.setdefault(program_id, RLock())

        def _persist_objc() -> None:
            if entry_text is not None:
                self._artifact_cache.clear_prefix(program_id, f"decompile:{entry_text}:")
            self.save(program_id, preserve_search_index=True, preserve_memory_mirror=True, preserve_decompilers=True, preserve_decompile_cache=True)

        with resolve_lock:
            with self._lock:
                if norm_entry is not None and norm_entry in self._objc_resolved_entries.get(program_id, ()):
                    return True
                if program_id in self._objc_resolve_skipped:
                    return analyzers.objc_messages_resolved_for(program, function)
            resolved, failed = self.runtime._resolve_objc_messages_status(program, function, timeout_seconds=timeout_seconds, persist=_persist_objc)
            if failed:
                with self._lock:
                    self._objc_resolve_skipped.add(program_id)
                _LOGGER.info("程序 %s 按需 ObjC 消息解析失败或超时，后续反编译将跳过按需解析（可用 analyzer_run 手动补跑）", program_id)
            elif resolved:
                if norm_entry is not None:
                    with self._lock:
                        self._objc_resolved_entries.setdefault(program_id, set()).add(norm_entry)
            else:
                with self._lock:
                    self._objc_pending_programs.discard(program_id)
            return resolved

    def close_all(self) -> None:
        from .tools import writes as _writes_mod

        self._stop_program_reaper()
        with self._lock:
            program_ids = tuple(self._programs)
        _LOGGER.info("close_all: closing %d open program(s)", len(program_ids))
        failures: list[BaseException] = []
        for pid in program_ids:
            try:
                self.close(pid)
            except BaseException as error:
                _writes_mod.stop_deferred_save_timers(self, pid, wait_in_flight=True)
                failures.append(error)
        if not failures:
            _writes_mod.cancel_deferred_saves(self, wait_in_flight=True)
        if (pool := getattr(self, "_decompiler_pool", None)) is not None:
            pool.dispose_all()
        _LOGGER.info("close_all: finished, %d closed, %d failed", len(program_ids) - len(failures), len(failures))
        if len(failures) == 1:
            raise failures[0]
        if failures:
            raise BaseExceptionGroup("关闭多个程序会话失败", failures)
