"""服务配置加载与边界校验。"""

from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import ip_address
from pathlib import Path
from socket import inet_aton
from typing import Mapping
import os
import re
import shlex
import tomllib
from urllib.parse import urlsplit

from .hardware import (
    HardwareProfile,
    detect_effective_cpus,
    detect_hardware_profile,
    scale_analysis_workers,
    scale_tool_workers,
)


class ConfigurationError(ValueError):
    """配置文件或环境变量不符合公开契约。"""


def validate_http_auth_token(token: str | None) -> None:
    if token is None or not token.strip():
        raise ConfigurationError("必须设置 GHIDRA_MCP_AUTH_TOKEN")
    if token != token.strip():
        raise ConfigurationError("GHIDRA_MCP_AUTH_TOKEN 不允许包含首尾空白")
    if len(token.encode("utf-8")) < 32:
        raise ConfigurationError("GHIDRA_MCP_AUTH_TOKEN 至少需要 32 个 UTF-8 字节")


_HEAP_PERCENT = re.compile(r"(\d+(?:\.\d+)?)%")
_HEAP_ABSOLUTE = re.compile(r"(\d+)([kKmMgGtT])")
_JAVA_TOOL_XMX = re.compile(r"-Xmx(\d+[kKmMgGtT])")
_JAVA_TOOL_MAX_RAM_PCT = re.compile(r"-XX:MaxRAMPercentage=(\d+(?:\.\d+)?)")


def default_jvm_max_heap(profile: HardwareProfile | None = None) -> str:
    """默认按 HardwareProfile 自适应预算计算 JVM 最大堆（为原生反编译器保留堆外内存）。"""

    resolved = detect_hardware_profile() if profile is None else profile
    return f"{resolved.jvm_xmx_gib}g"


def java_tool_options_heap_override(environ: Mapping[str, str] | None = None) -> str | None:
    """从 JAVA_TOOL_OPTIONS 中提取显式堆上限覆盖（-Xmx 或 -XX:MaxRAMPercentage）。"""

    env = os.environ if environ is None else environ
    raw = (env.get("JAVA_TOOL_OPTIONS") or "").strip()
    if not raw:
        return None
    try:
        tokens = shlex.split(raw)
    except ValueError:
        tokens = raw.split()
    for token in reversed(tokens):
        if (m := _JAVA_TOOL_XMX.fullmatch(token)) is not None:
            candidate = m.group(1)
            try:
                jvm_heap_argument(candidate)
            except ConfigurationError:
                continue
            return candidate
        if (m := _JAVA_TOOL_MAX_RAM_PCT.fullmatch(token)) is not None:
            candidate = f"{m.group(1)}%"
            try:
                jvm_heap_argument(candidate)
            except ConfigurationError:
                continue
            return candidate
    return None


def resolve_jvm_max_heap(
    configured: str,
    *,
    profile: HardwareProfile,
    environ: Mapping[str, str] | None = None,
) -> str:
    """将配置的 jvm_max_heap 解析为实际传给 JVM 的堆参数值。

    - 显式配置（如 "24g"、"70%"）直接生效；
    - 默认 "auto" 优先尊重 JAVA_TOOL_OPTIONS 中的 -Xmx / -XX:MaxRAMPercentage，
      否则采用 HardwareProfile.jvm_xmx_gib，避免 MaxRAMPercentage=70 挤占原生反编译器内存。
    """

    text = configured.strip()
    if text.lower() == "auto":
        tool_override = java_tool_options_heap_override(environ)
        if tool_override is not None:
            return tool_override
        return default_jvm_max_heap(profile)
    return text


def jvm_heap_argument(value: str) -> str:
    """把 ghidra.jvm_max_heap 翻译成 JVM 参数："auto" 按硬件画像自适应，"70%" 为比例，"24g" 为绝对值。"""

    text = value.strip()
    if text.lower() == "auto":
        return f"-Xmx{detect_hardware_profile().jvm_xmx_gib}g"
    if (percent := _HEAP_PERCENT.fullmatch(text)) is not None:
        number = float(percent.group(1))
        if not 1 <= number <= 95:
            raise ConfigurationError("ghidra.jvm_max_heap 的百分比必须在 1 到 95 之间")
        return f"-XX:MaxRAMPercentage={percent.group(1)}"
    if (absolute := _HEAP_ABSOLUTE.fullmatch(text)) is not None:
        if int(absolute.group(1)) < 1:
            raise ConfigurationError("ghidra.jvm_max_heap 必须大于 0")
        return f"-Xmx{absolute.group(1)}{absolute.group(2)}"
    raise ConfigurationError(f"ghidra.jvm_max_heap 必须形如 auto、70% 或 24g，实际为 {value!r}")


@dataclass(frozen=True, slots=True)
class Settings:
    install_dir: Path | None = None
    analysis_timeout_seconds: int = 3600
    jvm_max_heap: str = "auto"
    tool_workers: int = 4
    analysis_workers: int = 2
    host: str = "127.0.0.1"
    port: int = 8765
    storage_root: Path = Path("data/projects")
    input_root: Path | None = None
    public_url: str | None = None
    auth_token: str | None = field(default=None, repr=False)
    transfer_ttl_seconds: int = 900
    max_upload_bytes: int = 4 * 1024**3
    observability_enabled: bool = True


_ALLOWED_KEYS = {
    "ghidra": {
        "install_dir",
        "analysis_timeout_seconds",
        "jvm_max_heap",
        "tool_workers",
        "analysis_workers",
    },
    "server": {"host", "port", "public_url", "observability_enabled"},
    "storage": {"root", "input_root"},
    "transfer": {"ttl_seconds", "max_upload_bytes"},
}

_STDIO_REMOVED = "stdio 模式已移除，服务只运行 streamable-http；请删除{where}"
_MAX_WORKERS_RENAMED = (
    "{where} 已更名为 ghidra.tool_workers（环境变量 GHIDRA_MCP_TOOL_WORKERS），"
    "分析任务另由 ghidra.analysis_workers 控制；请改用新名称"
)


def _read_toml(path: Path | None) -> dict[str, object]:
    if path is None or not path.exists():
        return {}
    with path.open("rb") as stream:
        document = tomllib.load(stream)
    for section, values in document.items():
        if section not in _ALLOWED_KEYS:
            raise ConfigurationError(f"未知配置节 {section}，来源 {path.name}")
        if not isinstance(values, dict):
            raise ConfigurationError(f"配置节 {section} 必须是表，来源 {path.name}")
        for key in values:
            if section == "server" and key == "transport":
                raise ConfigurationError(
                    _STDIO_REMOVED.format(where=f"配置键 server.transport，来源 {path.name}")
                )
            if section == "server" and key == "max_workers":
                raise ConfigurationError(
                    _MAX_WORKERS_RENAMED.format(where=f"配置键 server.max_workers（{path.name}）")
                )
            if key not in _ALLOWED_KEYS[section]:
                raise ConfigurationError(f"未知配置键 {section}.{key}，来源 {path.name}")
    return document


def _read_dotenv(path: Path | None) -> dict[str, str]:
    if path is None or not path.exists():
        return {}
    values: dict[str, str] = {}
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped_line = raw_line.strip()
        if not stripped_line or stripped_line.startswith("#"):
            continue
        key, separator, value = raw_line.partition("=")
        if not separator or not key.strip():
            raise ConfigurationError(f"无效 .env 行 {line_number}，来源 {path.name}")
        key = key.strip()
        if (
            key == "GHIDRA_MCP_AUTH_TOKEN"
            and len(value) >= 2
            and value[0] == value[-1]
            and value[0] in {'"', "'"}
        ):
            value = value[1:-1]
        elif key != "GHIDRA_MCP_AUTH_TOKEN":
            value = value.strip().strip('"').strip("'")
        values[key] = value
    return values


def _integer(value: object, *, key: str) -> int:
    try:
        return int(value)
    except (TypeError, ValueError) as error:
        raise ConfigurationError(f"{key} 必须是整数，实际为 {value!r}") from error


def _boolean(value: object, *, key: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in {"1", "true", "yes", "on"}:
            return True
        if normalized in {"0", "false", "no", "off"}:
            return False
    raise ConfigurationError(f"{key} 必须是布尔值，实际为 {value!r}")


def normalize_http_public_url(value: str | None) -> str:
    if value is None or not value.strip():
        raise ConfigurationError("必须设置 GHIDRA_MCP_PUBLIC_URL")
    try:
        parsed = urlsplit(value.strip())
        port = parsed.port
    except ValueError as error:
        raise ConfigurationError("GHIDRA_MCP_PUBLIC_URL 必须是有效的 HTTP(S) 根 URL") from error
    hostname = parsed.hostname
    if (
        parsed.scheme not in {"http", "https"}
        or hostname is None
        or _is_unspecified_host(hostname)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
        or any(character.isspace() for character in parsed.netloc)
    ):
        raise ConfigurationError("GHIDRA_MCP_PUBLIC_URL 必须是有效的 HTTP(S) 根 URL")
    normalized = f"{parsed.scheme}://{parsed.hostname}"
    if ":" in parsed.hostname:
        normalized = f"{parsed.scheme}://[{parsed.hostname}]"
    if port is not None:
        normalized = f"{normalized}:{port}"
    return normalized


def _is_unspecified_host(hostname: str) -> bool:
    candidate = hostname.removesuffix(".")
    try:
        address = ip_address(candidate)
        mapped_address = getattr(address, "ipv4_mapped", None)
        return address.is_unspecified or (
            mapped_address is not None and mapped_address.is_unspecified
        )
    except ValueError:
        try:
            return inet_aton(candidate) == b"\0\0\0\0"
        except OSError:
            return False


def _usable_cpus() -> int:
    return detect_effective_cpus()


def default_tool_workers() -> int:
    """Imports and tool calls scale with effective CPUs: clamp(int(0.75 * C), 6, 48)."""

    return scale_tool_workers(_usable_cpus())


def default_analysis_workers() -> int:
    """Analysis workers scale with effective CPUs: clamp(C // 2, 2, 32)."""

    return scale_analysis_workers(_usable_cpus())


def load_settings(
    *,
    config_path: Path | None = Path("data/config/default.toml"),
    dotenv_path: Path | None = Path(".env"),
    environ: Mapping[str, str] | None = None,
) -> Settings:
    """按环境变量、.env、TOML、默认值的顺序合并配置。"""

    document = _read_toml(config_path)
    dotenv = _read_dotenv(dotenv_path)
    environment = os.environ if environ is None else environ

    for source in (environment, dotenv):
        if "GHIDRA_MCP_TRANSPORT" in source:
            raise ConfigurationError(_STDIO_REMOVED.format(where="环境变量 GHIDRA_MCP_TRANSPORT"))
        if "GHIDRA_MCP_MAX_WORKERS" in source:
            raise ConfigurationError(
                _MAX_WORKERS_RENAMED.format(where="环境变量 GHIDRA_MCP_MAX_WORKERS")
            )

    server = document.get("server", {})
    ghidra = document.get("ghidra", {})
    storage = document.get("storage", {})
    transfer = document.get("transfer", {})
    assert (
        isinstance(server, dict)
        and isinstance(ghidra, dict)
        and isinstance(storage, dict)
        and isinstance(transfer, dict)
    )

    def value(
        env_key: str, toml_values: dict[str, object], toml_key: str, default: object
    ) -> object:
        return environment.get(env_key, dotenv.get(env_key, toml_values.get(toml_key, default)))

    auth_token = environment.get("GHIDRA_MCP_AUTH_TOKEN", dotenv.get("GHIDRA_MCP_AUTH_TOKEN", ""))
    auth_token = auth_token or None
    validate_http_auth_token(auth_token)
    input_value = value("GHIDRA_MCP_INPUT_ROOT", storage, "input_root", "")
    input_root = Path(str(input_value)).resolve() if input_value else None
    install_value = value("GHIDRA_INSTALL_DIR", ghidra, "install_dir", "")
    install_dir = Path(str(install_value)).resolve() if install_value else None
    analysis_timeout_seconds = _integer(
        value(
            "GHIDRA_MCP_ANALYSIS_TIMEOUT_SECONDS",
            ghidra,
            "analysis_timeout_seconds",
            3600,
        ),
        key="ghidra.analysis_timeout_seconds",
    )
    if not 1 <= analysis_timeout_seconds <= 86400:
        raise ConfigurationError("ghidra.analysis_timeout_seconds 必须在 1 到 86400 之间")
    jvm_max_heap = str(value("GHIDRA_MCP_JVM_MAX_HEAP", ghidra, "jvm_max_heap", "auto")).strip()
    jvm_heap_argument(jvm_max_heap)
    tool_workers = _integer(
        value("GHIDRA_MCP_TOOL_WORKERS", ghidra, "tool_workers", default_tool_workers()),
        key="ghidra.tool_workers",
    )
    if not 1 <= tool_workers <= 128:
        raise ConfigurationError("ghidra.tool_workers 必须在 1 到 128 之间")
    analysis_workers = _integer(
        value(
            "GHIDRA_MCP_ANALYSIS_WORKERS", ghidra, "analysis_workers", default_analysis_workers()
        ),
        key="ghidra.analysis_workers",
    )
    if not 1 <= analysis_workers <= 64:
        raise ConfigurationError("ghidra.analysis_workers 必须在 1 到 64 之间")
    port = _integer(value("GHIDRA_MCP_PORT", server, "port", 8765), key="server.port")
    if not 1 <= port <= 65535:
        raise ConfigurationError("server.port 必须在 1 到 65535 之间")
    public_url_value = str(value("GHIDRA_MCP_PUBLIC_URL", server, "public_url", "")).strip()
    public_url = normalize_http_public_url(public_url_value)
    transfer_ttl_seconds = _integer(
        value("GHIDRA_MCP_TRANSFER_TTL_SECONDS", transfer, "ttl_seconds", 900),
        key="transfer.ttl_seconds",
    )
    if not 60 <= transfer_ttl_seconds <= 86400:
        raise ConfigurationError("transfer.ttl_seconds 必须在 60 到 86400 之间")
    max_upload_bytes = _integer(
        value("GHIDRA_MCP_MAX_UPLOAD_BYTES", transfer, "max_upload_bytes", 4 * 1024**3),
        key="transfer.max_upload_bytes",
    )
    if not 1 <= max_upload_bytes <= 64 * 1024**3:
        raise ConfigurationError("transfer.max_upload_bytes 必须在 1 到 64 GiB 之间")
    observability_enabled = _boolean(
        value("GHIDRA_MCP_OBSERVABILITY_ENABLED", server, "observability_enabled", True),
        key="server.observability_enabled",
    )

    return Settings(
        install_dir=install_dir,
        analysis_timeout_seconds=analysis_timeout_seconds,
        jvm_max_heap=jvm_max_heap,
        tool_workers=tool_workers,
        analysis_workers=analysis_workers,
        host=str(value("GHIDRA_MCP_HOST", server, "host", "127.0.0.1")),
        port=port,
        storage_root=Path(str(value("GHIDRA_MCP_STORAGE_ROOT", storage, "root", "data/projects"))),
        input_root=input_root,
        public_url=public_url,
        auth_token=auth_token,
        transfer_ttl_seconds=transfer_ttl_seconds,
        max_upload_bytes=max_upload_bytes,
        observability_enabled=observability_enabled,
    )
