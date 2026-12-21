"""调用容器随附的原生 swift-demangle（或进程内 libswiftCore.so），批量还原 Swift 重整名。"""

from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
import ctypes
import ctypes.util
import logging
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
from typing import Any, TypeVar

from .hardware import current_hardware_profile

ENVIRONMENT_VARIABLE, CORE_LIB_ENVIRONMENT_VARIABLE = "GHIDRA_SWIFT_DEMANGLER", "GHIDRA_SWIFT_CORE_LIB"
_DEFAULT_SWIFT_CORE_LIB_PATHS = ("/opt/swift/usr/lib/swift/linux/libswiftCore.so",)
TIMEOUT_SECONDS, MIN_PARALLEL_CHUNK, MAX_PARALLEL_CHUNK, EXPAND_CHUNK = 30, 2_000, 10_000, 20_000
MAX_IN_PROCESS_SYMBOL_BYTES = 4096
_STDIN_SYMBOL, _SEPARATOR = re.compile(r"(?:_T|_?\$[Ss])[_a-zA-Z0-9$.]+"), "#ghidra-mcp#"
_LOGGER, _NATIVE_LOCK = logging.getLogger(__name__), threading.Lock()
_NATIVE_CACHE_KEY: tuple[str, int] | None = None
_NATIVE_DEMANGLER: "_NativeSwiftDemangler | None" = None
_T = TypeVar("_T")


class SwiftDemanglerError(RuntimeError):
    """原生 demangler 缺失、超时或输出与输入不对应。"""


def _default_max_workers() -> int:
    return min(16, max(1, max(1, current_hardware_profile().effective_cpus) // 2))


def _split_chunks(items: Sequence[str], *, max_workers: int, min_chunk: int = MIN_PARALLEL_CHUNK, max_chunk: int = MAX_PARALLEL_CHUNK) -> list[Sequence[str]]:
    total = len(items)
    if total == 0:
        return []
    if total <= min_chunk or max_workers <= 1:
        return [items]
    chunk_count = max(1, math.ceil(total / max(min_chunk, min(max_chunk, math.ceil(total / max_workers)))))
    if chunk_count == 1:
        return [items]
    base, extra = divmod(total, chunk_count)
    chunks, pos = [], 0
    for idx in range(chunk_count):
        size = base + (1 if idx < extra else 0)
        chunks.append(items[pos : pos + size])
        pos += size
    return chunks


def _run_chunks(items: Sequence[str], fn: Callable[[Sequence[str]], _T], *, max_workers: int | None, max_chunk: int) -> list[_T]:
    workers = _default_max_workers() if max_workers is None else max(1, int(max_workers))
    chunks = _split_chunks(items, max_workers=workers, min_chunk=MIN_PARALLEL_CHUNK, max_chunk=max_chunk)
    if len(chunks) == 1:
        return [fn(chunks[0])]
    with ThreadPoolExecutor(max_workers=min(workers, len(chunks))) as executor:
        return list(executor.map(fn, chunks))


def demangler_path() -> str | None:
    if configured := os.environ.get(ENVIRONMENT_VARIABLE, "").strip():
        return configured if os.access(configured, os.X_OK) and Path(configured).is_file() else None
    return shutil.which("swift-demangle")


def _sibling_swift_core_lib(binary_path: str) -> str | None:
    for base in (Path(binary_path), Path(binary_path).resolve()):
        if (cand := base.parent.parent / "lib" / "swift" / "linux" / "libswiftCore.so").is_file():
            return str(cand)
    return None


def swift_core_lib_path() -> str | None:
    if configured_lib := os.environ.get(CORE_LIB_ENVIRONMENT_VARIABLE, "").strip():
        return configured_lib if Path(configured_lib).is_file() else None
    if configured_bin := os.environ.get(ENVIRONMENT_VARIABLE, "").strip():
        return _sibling_swift_core_lib(configured_bin) if os.access(configured_bin, os.X_OK) and Path(configured_bin).is_file() else None
    if (which_bin := shutil.which("swift-demangle")) and (sibling := _sibling_swift_core_lib(which_bin)) is not None:
        return sibling
    return next((p for p in _DEFAULT_SWIFT_CORE_LIB_PATHS if Path(p).is_file()), None)


def _load_libc_free() -> Any:
    try:
        free_fn = ctypes.CDLL(None).free
    except (OSError, AttributeError):
        if not (libc_name := ctypes.util.find_library("c")):
            raise
        free_fn = ctypes.CDLL(libc_name).free
    free_fn.argtypes, free_fn.restype = [ctypes.c_void_p], None
    return free_fn


class _NativeSwiftDemangler:
    __slots__ = ("path", "_lib", "_swift_demangle", "_free")

    def __init__(self, path: str) -> None:
        self.path, self._lib = path, ctypes.CDLL(path)
        fn = self._lib.swift_demangle
        fn.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t), ctypes.c_uint32]
        fn.restype = ctypes.c_void_p
        self._swift_demangle, self._free = fn, _load_libc_free()

    def demangle(self, name: str) -> str | None:
        raw = name.encode("utf-8")
        if len(raw) > MAX_IN_PROCESS_SYMBOL_BYTES:
            raise ValueError(f"Symbol exceeds MAX_IN_PROCESS_SYMBOL_BYTES ({MAX_IN_PROCESS_SYMBOL_BYTES})")
        if not (ptr := self._swift_demangle(raw, len(raw), None, None, 0)):
            return None
        try:
            return ctypes.string_at(ptr).decode("utf-8", errors="replace")
        finally:
            self._free(ptr)


def _reset_native_cache() -> None:
    global _NATIVE_CACHE_KEY, _NATIVE_DEMANGLER
    with _NATIVE_LOCK:
        _NATIVE_CACHE_KEY, _NATIVE_DEMANGLER = None, None


def _get_native_demangler() -> _NativeSwiftDemangler | None:
    global _NATIVE_CACHE_KEY, _NATIVE_DEMANGLER
    if (lib_path := swift_core_lib_path()) is None:
        return None
    cache_key = (lib_path, id(ctypes.CDLL))
    with _NATIVE_LOCK:
        if _NATIVE_CACHE_KEY == cache_key:
            return _NATIVE_DEMANGLER
        try:
            loaded: _NativeSwiftDemangler | None = _NativeSwiftDemangler(lib_path)
        except (OSError, AttributeError) as error:
            _LOGGER.warning("无法加载 libswiftCore.so（%s），回退到子进程 swift-demangle：%s", lib_path, error)
            loaded = None
        _NATIVE_CACHE_KEY, _NATIVE_DEMANGLER = cache_key, loaded
        return loaded


def native_demangler_available() -> bool:
    return _get_native_demangler() is not None


def demangler_available() -> bool:
    return demangler_path() is not None or native_demangler_available()


def _invoke_subprocess(cmd: list[str], text_in: str, *, timeout: float, batch: bool = False) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(cmd, input=text_in, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired as error:
        if batch:
            raise SwiftDemanglerError("批量 swift-demangle 超时") from error
        raise SwiftDemanglerError(f"swift-demangle 超过 {TIMEOUT_SECONDS} 秒未返回") from error
    except OSError as error:
        _LOGGER.warning("无法运行 swift-demangle（%s）：%s", cmd[0], error)
        raise SwiftDemanglerError(f"无法运行 swift-demangle：{error.strerror or type(error).__name__}") from error


def _run(path: str, lines: Sequence[str]) -> list[str]:
    completed = _invoke_subprocess([path], "\n".join(lines) + "\n", timeout=TIMEOUT_SECONDS)
    output = completed.stdout.split("\n")
    if output and output[-1] == "":
        output.pop()
    if completed.returncode != 0 or len(output) != len(lines):
        raise SwiftDemanglerError(f"swift-demangle 退出码 {completed.returncode}，输出 {len(output)} 行，输入 {len(lines)} 行")
    return output


def expandable(name: str) -> bool:
    return _STDIN_SYMBOL.fullmatch(name) is not None


def _expand_chunk(path: str, names: Sequence[str]) -> dict[str, str]:
    payload = "\n".join(x for name in names for x in (name, _SEPARATOR)) + "\n"
    completed = _invoke_subprocess([path, "--compact", "--expand"], payload, timeout=TIMEOUT_SECONDS + len(names) // 100, batch=True)
    groups = completed.stdout.split(f"\n{_SEPARATOR}\n")
    if completed.returncode != 0 or len(groups) != len(names) + 1:
        raise SwiftDemanglerError(f"swift-demangle 退出码 {completed.returncode}，批量输出无法按 {len(names)} 个名字切分")
    return {name: group + "\n" for name, group in zip(names, groups) if group.startswith(f"Demangling for {name}\n")}


def expand_many(names: Sequence[str], *, max_workers: int | None = None) -> dict[str, str]:
    if (path := demangler_path()) is None:
        raise SwiftDemanglerError(f"未找到 Swift demangler（{ENVIRONMENT_VARIABLE}）")
    if not (unique := list(dict.fromkeys(name for name in names if expandable(name)))):
        return {}
    outputs: dict[str, str] = {}
    for chunk_result in _run_chunks(unique, lambda c: _expand_chunk(path, c), max_workers=max_workers, max_chunk=min(MAX_PARALLEL_CHUNK, EXPAND_CHUNK)):
        outputs |= chunk_result
    return outputs


def demangle_one(name: str) -> str | None:
    stripped = name.strip()
    if not stripped or any(ch in name for ch in "\n\r\x00"):
        return None
    if len(stripped.encode("utf-8")) <= MAX_IN_PROCESS_SYMBOL_BYTES and (native := _get_native_demangler()) is not None:
        text = native.demangle(stripped)
        return None if text is None or text == stripped else text
    result = demangle_many([name])[0]["demangled"]
    return result if isinstance(result, str) else None


def demangle_many(names: Sequence[str], *, max_workers: int | None = None) -> list[dict[str, object]]:
    native = _get_native_demangler()
    path = None if native is not None else demangler_path()
    if native is None and path is None:
        raise SwiftDemanglerError(f"未找到 Swift demangler：请把 {ENVIRONMENT_VARIABLE} 设为 swift-demangle 的完整路径（官方容器镜像已内置）")
    results: list[dict[str, object]] = [{"mangled": name, "demangled": None, "error": None} for name in names]
    runnable: list[int] = []
    for index, name in enumerate(names):
        if not name.strip() or any(ch in name for ch in "\n\r\x00"):
            results[index]["error"] = "名称为空或含换行/NUL"
        else:
            runnable.append(index)
    if not runnable:
        return results
    if native is not None:
        native_runnable: list[int] = []
        subproc_runnable: list[int] = []
        for idx in runnable:
            s = names[idx].strip()
            if len(s.encode("utf-8")) > MAX_IN_PROCESS_SYMBOL_BYTES:
                subproc_runnable.append(idx)
            else:
                native_runnable.append(idx)
        for idx in native_runnable:
            s = names[idx].strip()
            t = native.demangle(s)
            results[idx]["error" if (t is None or t == s) else "demangled"] = "不是可识别的 Swift 重整名" if (t is None or t == s) else t
        if not subproc_runnable:
            return results
        subproc_path = demangler_path()
        if subproc_path is None:
            raise SwiftDemanglerError(
                f"超长 Swift 符号（>{MAX_IN_PROCESS_SYMBOL_BYTES} 字节）需要子进程 swift-demangle，但未找到（{ENVIRONMENT_VARIABLE}）"
            )
        subproc_output = [
            item
            for out in _run_chunks(
                [names[i].strip() for i in subproc_runnable],
                lambda c: _run(subproc_path, c),
                max_workers=max_workers,
                max_chunk=MAX_PARALLEL_CHUNK,
            )
            for item in out
        ]
        for idx, text in zip(subproc_runnable, subproc_output):
            stripped = names[idx].strip()
            results[idx]["error" if text == stripped else "demangled"] = "不是可识别的 Swift 重整名" if text == stripped else text
        return results
    assert path is not None
    output = [item for out in _run_chunks([names[i].strip() for i in runnable], lambda c: _run(path, c), max_workers=max_workers, max_chunk=MAX_PARALLEL_CHUNK) for item in out]
    for idx, text in zip(runnable, output):
        results[idx]["error" if text == names[idx].strip() else "demangled"] = "不是可识别的 Swift 重整名" if text == names[idx].strip() else text
    return results
