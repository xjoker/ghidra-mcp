"""调用容器随附的原生 swift-demangle，批量还原 Swift 重整名。"""

from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
import logging
import math
import os
from pathlib import Path
import re
import shutil
import subprocess

from .hardware import current_hardware_profile

ENVIRONMENT_VARIABLE = "GHIDRA_SWIFT_DEMANGLER"
TIMEOUT_SECONDS = 30
MIN_PARALLEL_CHUNK = 2_000
MAX_PARALLEL_CHUNK = 10_000

_LOGGER = logging.getLogger(__name__)


def _default_max_workers() -> int:
    cpus = max(1, current_hardware_profile().effective_cpus)
    return min(16, max(1, cpus // 2))


def _split_chunks(
    items: Sequence[str],
    *,
    max_workers: int,
    min_chunk: int = MIN_PARALLEL_CHUNK,
    max_chunk: int = MAX_PARALLEL_CHUNK,
) -> list[Sequence[str]]:
    total = len(items)
    if total == 0:
        return []
    if total <= min_chunk or max_workers <= 1:
        return [items]
    target_size = max(min_chunk, min(max_chunk, math.ceil(total / max_workers)))
    chunk_count = max(1, math.ceil(total / target_size))
    if chunk_count == 1:
        return [items]
    base, extra = divmod(total, chunk_count)
    chunks: list[Sequence[str]] = []
    pos = 0
    for idx in range(chunk_count):
        size = base + (1 if idx < extra else 0)
        chunks.append(items[pos : pos + size])
        pos += size
    return chunks


class SwiftDemanglerError(RuntimeError):
    """原生 demangler 缺失、超时或输出与输入不对应。"""


def demangler_path() -> str | None:
    configured = os.environ.get(ENVIRONMENT_VARIABLE, "").strip()
    if configured:
        return configured if os.access(configured, os.X_OK) and Path(configured).is_file() else None
    return shutil.which("swift-demangle")


def demangler_available() -> bool:
    return demangler_path() is not None


def _run(path: str, lines: Sequence[str]) -> list[str]:
    try:
        completed = subprocess.run(
            [path],
            input="\n".join(lines) + "\n",
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=TIMEOUT_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired as error:
        raise SwiftDemanglerError(f"swift-demangle 超过 {TIMEOUT_SECONDS} 秒未返回") from error
    except OSError as error:
        # The demangler path is a host path: log it, return only the reason.
        _LOGGER.warning("无法运行 swift-demangle（%s）：%s", path, error)
        raise SwiftDemanglerError(
            f"无法运行 swift-demangle：{error.strerror or type(error).__name__}"
        ) from error
    output = completed.stdout.split("\n")
    if output and output[-1] == "":
        output.pop()
    if completed.returncode != 0 or len(output) != len(lines):
        raise SwiftDemanglerError(
            f"swift-demangle 退出码 {completed.returncode}，输出 {len(output)} 行，输入 {len(lines)} 行"
        )
    return output


# swift-demangle 读 stdin 时用这个模式找符号；只有整行都匹配的名字才能与逐个调用的输出对齐。
_STDIN_SYMBOL = re.compile(r"(?:_T|_?\$[Ss])[_a-zA-Z0-9$.]+")
# 不含符号模式的分隔行会被原样回显，用来把批量输出按输入切回每个名字。
_SEPARATOR = "#ghidra-mcp#"
EXPAND_CHUNK = 20_000


def expandable(name: str) -> bool:
    return _STDIN_SYMBOL.fullmatch(name) is not None


def _expand_chunk(path: str, names: Sequence[str]) -> dict[str, str]:
    lines = []
    for name in names:
        lines += [name, _SEPARATOR]
    completed = subprocess.run(
        [path, "--compact", "--expand"],
        input="\n".join(lines) + "\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=TIMEOUT_SECONDS + len(names) // 100,
        check=False,
    )
    groups = completed.stdout.split(f"\n{_SEPARATOR}\n")
    if completed.returncode != 0 or len(groups) != len(names) + 1:
        raise SwiftDemanglerError(
            f"swift-demangle 退出码 {completed.returncode}，批量输出无法按 {len(names)} 个名字切分"
        )
    outputs = {}
    for name, group in zip(names, groups):
        if group.startswith(f"Demangling for {name}\n"):
            outputs[name] = group + "\n"
    return outputs


def _expand_chunk_checked(path: str, chunk: Sequence[str]) -> dict[str, str]:
    try:
        return _expand_chunk(path, chunk)
    except subprocess.TimeoutExpired as error:
        raise SwiftDemanglerError("批量 swift-demangle 超时") from error
    except OSError as error:
        # The demangler path is a host path: log it, return only the reason.
        _LOGGER.warning("无法运行 swift-demangle（%s）：%s", path, error)
        raise SwiftDemanglerError(
            f"无法运行 swift-demangle：{error.strerror or type(error).__name__}"
        ) from error


def expand_many(names: Sequence[str], *, max_workers: int | None = None) -> dict[str, str]:
    """用尽量少的进程按 ``--compact --expand`` 还原，返回 名字 → 与逐个调用相同的原样输出。

    只处理 :func:`expandable` 的名字；切分后对不上的名字不出现在结果里，由调用方逐个处理。
    """
    path = demangler_path()
    if path is None:
        raise SwiftDemanglerError(f"未找到 Swift demangler（{ENVIRONMENT_VARIABLE}）")
    unique = list(dict.fromkeys(name for name in names if expandable(name)))
    if not unique:
        return {}
    workers = _default_max_workers() if max_workers is None else max(1, int(max_workers))
    chunks = _split_chunks(
        unique,
        max_workers=workers,
        min_chunk=MIN_PARALLEL_CHUNK,
        max_chunk=min(MAX_PARALLEL_CHUNK, EXPAND_CHUNK),
    )
    if len(chunks) == 1:
        return _expand_chunk_checked(path, chunks[0])
    outputs: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=min(workers, len(chunks))) as executor:
        for chunk_result in executor.map(lambda chunk: _expand_chunk_checked(path, chunk), chunks):
            outputs |= chunk_result
    return outputs


def demangle_many(
    names: Sequence[str], *, max_workers: int | None = None
) -> list[dict[str, object]]:
    """逐个还原；没有变化的名字视为不是 Swift 重整名（demangled 为 null）。"""
    path = demangler_path()
    if path is None:
        raise SwiftDemanglerError(
            f"未找到 Swift demangler：请把 {ENVIRONMENT_VARIABLE} 设为 swift-demangle 的完整路径"
            "（官方容器镜像已内置）"
        )
    results: list[dict[str, object]] = [
        {"mangled": name, "demangled": None, "error": None} for name in names
    ]
    runnable = []
    for index, name in enumerate(names):
        if not name.strip() or any(char in name for char in "\n\r\x00"):
            results[index]["error"] = "名称为空或含换行/NUL"
        else:
            runnable.append(index)
    if runnable:
        stripped = [names[index].strip() for index in runnable]
        workers = _default_max_workers() if max_workers is None else max(1, int(max_workers))
        chunks = _split_chunks(
            stripped,
            max_workers=workers,
            min_chunk=MIN_PARALLEL_CHUNK,
            max_chunk=MAX_PARALLEL_CHUNK,
        )
        if len(chunks) == 1:
            output = _run(path, chunks[0])
        else:
            output = []
            with ThreadPoolExecutor(max_workers=min(workers, len(chunks))) as executor:
                for chunk_out in executor.map(lambda chunk: _run(path, chunk), chunks):
                    output.extend(chunk_out)
        for index, text in zip(runnable, output):
            if text == names[index].strip():
                results[index]["error"] = "不是可识别的 Swift 重整名"
            else:
                results[index]["demangled"] = text
    return results
