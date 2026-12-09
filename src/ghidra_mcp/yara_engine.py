"""纯 Rust/Python YARA-X 规则扫描引擎封装。

强制限制规则源码体积（2 MiB）与扫描超时时间，输出结构化匹配结果，
所有异常统一收敛为 YaraError(ValueError) 且不暴露宿主机路径。
"""

from __future__ import annotations

import logging
from pathlib import Path
import re

import yara_x

_LOGGER = logging.getLogger(__name__)

MAX_RULE_SOURCE_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_SCAN_FILE_BYTES = 256 * 1024 * 1024  # 256 MiB
DEFAULT_MAX_MATCHES = 200
DEFAULT_TIMEOUT_SECONDS = 10
MAX_TIMEOUT_SECONDS = 300
_MAX_OFFSETS_PER_PATTERN = 200

_HOST_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._-]+){2,}|[A-Za-z]:\\[^\s'\"]+")


class YaraError(ValueError):
    """YARA 规则编译失败、扫描超时、参数非法或读取失败。"""


def _sanitize_error(message: str) -> str:
    cleaned = _HOST_PATH_RE.sub("<path>", str(message)).strip()
    if len(cleaned) > 512:
        cleaned = cleaned[:512] + "..."
    return cleaned or "未知 YARA 错误"


def scan_bytes_with_yara(
    data: bytes,
    rules_source: str,
    *,
    max_matches: int = DEFAULT_MAX_MATCHES,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, object]:
    """使用 yara-x 编译规则并扫描字节流，返回结构化命中信息。"""

    if not isinstance(rules_source, str) or not rules_source.strip():
        raise YaraError("YARA 规则源码不能为空")

    rule_bytes = rules_source.encode("utf-8", errors="replace")
    if len(rule_bytes) > MAX_RULE_SOURCE_BYTES:
        raise YaraError(
            f"YARA 规则源码大小 {len(rule_bytes)} 字节超过上限 {MAX_RULE_SOURCE_BYTES} 字节"
        )

    if not isinstance(max_matches, int) or max_matches < 1:
        raise YaraError("max_matches 必须是大于等于 1 的整数")

    if not isinstance(timeout_seconds, int) or not 1 <= timeout_seconds <= MAX_TIMEOUT_SECONDS:
        raise YaraError(f"timeout_seconds 必须在 1 到 {MAX_TIMEOUT_SECONDS} 秒之间")

    compiler = yara_x.Compiler()
    try:
        compiler.add_source(rules_source)
        rules = compiler.build()
    except yara_x.CompileError as err:
        raise YaraError(f"YARA 规则编译失败：{_sanitize_error(str(err))}") from err
    except Exception as err:
        raise YaraError(f"YARA 规则编译异常：{type(err).__name__}") from err

    scanner = yara_x.Scanner(rules)
    scanner.set_timeout(timeout_seconds)
    scanner.max_matches_per_pattern(_MAX_OFFSETS_PER_PATTERN)

    try:
        scan_result = scanner.scan(data)
    except yara_x.TimeoutError as err:
        raise YaraError(f"YARA 扫描超时（超过 {timeout_seconds} 秒）") from err
    except yara_x.ScanError as err:
        raise YaraError(f"YARA 扫描失败：{_sanitize_error(str(err))}") from err
    except Exception as err:
        raise YaraError(f"YARA 扫描异常：{type(err).__name__}") from err

    matching_rules = list(scan_result.matching_rules)
    total_matches = len(matching_rules)
    truncated = total_matches > max_matches

    formatted_rules: list[dict[str, object]] = []
    for rule in matching_rules[:max_matches]:
        patterns: list[dict[str, object]] = []
        for pattern in rule.patterns:
            offsets = [int(match.offset) for match in pattern.matches[:_MAX_OFFSETS_PER_PATTERN]]
            if offsets:
                patterns.append(
                    {
                        "identifier": str(pattern.identifier),
                        "offsets": offsets,
                    }
                )
        formatted_rules.append(
            {
                "identifier": str(rule.identifier),
                "namespace": str(rule.namespace),
                "tags": [str(tag) for tag in rule.tags],
                "patterns": patterns,
            }
        )

    return {
        "engine": "yara-x",
        "matched_rules": formatted_rules,
        "total_matches": total_matches,
        "truncated": truncated,
    }


def scan_path_with_yara(
    path: Path,
    rules_source: str,
    *,
    max_matches: int = DEFAULT_MAX_MATCHES,
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = MAX_SCAN_FILE_BYTES,
) -> dict[str, object]:
    """读取磁盘文件并使用 yara-x 扫描；错误消息不暴露宿主机路径。"""

    try:
        size = path.stat().st_size
    except OSError as err:
        _LOGGER.warning("无法读取 YARA 扫描目标 %s：%s", path, err)
        raise YaraError(f"无法读取目标文件：{err.strerror or type(err).__name__}") from err

    if size > max_bytes:
        raise YaraError(f"目标文件大小 {size} 字节超过 YARA 扫描上限 {max_bytes} 字节")

    try:
        data = path.read_bytes()
    except OSError as err:
        _LOGGER.warning("无法读取 YARA 扫描目标 %s：%s", path, err)
        raise YaraError(f"无法读取目标文件：{err.strerror or type(err).__name__}") from err

    return scan_bytes_with_yara(
        data,
        rules_source,
        max_matches=max_matches,
        timeout_seconds=timeout_seconds,
    )
