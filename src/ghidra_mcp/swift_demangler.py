"""调用容器随附的原生 swift-demangle，批量还原 Swift 重整名。"""

from collections.abc import Sequence
import logging
import os
from pathlib import Path
import re
import shutil
import subprocess

ENVIRONMENT_VARIABLE = "GHIDRA_SWIFT_DEMANGLER"
TIMEOUT_SECONDS = 30

_LOGGER = logging.getLogger(__name__)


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


def expand_many(names: Sequence[str]) -> dict[str, str]:
    """用尽量少的进程按 ``--compact --expand`` 还原，返回 名字 → 与逐个调用相同的原样输出。

    只处理 :func:`expandable` 的名字；切分后对不上的名字不出现在结果里，由调用方逐个处理。
    """
    path = demangler_path()
    if path is None:
        raise SwiftDemanglerError(f"未找到 Swift demangler（{ENVIRONMENT_VARIABLE}）")
    unique = list(dict.fromkeys(name for name in names if expandable(name)))
    outputs: dict[str, str] = {}
    for start in range(0, len(unique), EXPAND_CHUNK):
        try:
            outputs |= _expand_chunk(path, unique[start : start + EXPAND_CHUNK])
        except subprocess.TimeoutExpired as error:
            raise SwiftDemanglerError("批量 swift-demangle 超时") from error
        except OSError as error:
            # The demangler path is a host path: log it, return only the reason.
            _LOGGER.warning("无法运行 swift-demangle（%s）：%s", path, error)
            raise SwiftDemanglerError(
                f"无法运行 swift-demangle：{error.strerror or type(error).__name__}"
            ) from error
    return outputs


def demangle_many(names: Sequence[str]) -> list[dict[str, object]]:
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
        output = _run(path, [names[index].strip() for index in runnable])
        for index, text in zip(runnable, output):
            if text == names[index].strip():
                results[index]["error"] = "不是可识别的 Swift 重整名"
            else:
                results[index]["demangled"] = text
    return results
