"""调用容器随附的原生 swift-demangle，批量还原 Swift 重整名。"""

from collections.abc import Sequence
import os
from pathlib import Path
import shutil
import subprocess

ENVIRONMENT_VARIABLE = "GHIDRA_SWIFT_DEMANGLER"
TIMEOUT_SECONDS = 30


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
        raise SwiftDemanglerError(f"无法运行 {path}：{error}") from error
    output = completed.stdout.split("\n")
    if output and output[-1] == "":
        output.pop()
    if completed.returncode != 0 or len(output) != len(lines):
        raise SwiftDemanglerError(
            f"swift-demangle 退出码 {completed.returncode}，输出 {len(output)} 行，输入 {len(lines)} 行"
        )
    return output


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
