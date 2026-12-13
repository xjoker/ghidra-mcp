"""服务配置加载与边界校验。"""
from __future__ import annotations
from dataclasses import dataclass, field
from ipaddress import ip_address
import os
from pathlib import Path
import re
import shlex
from socket import inet_aton
import tomllib
from typing import Mapping
from urllib.parse import urlsplit
from .hardware import HardwareProfile, detect_effective_cpus, detect_hardware_profile, scale_analysis_workers, scale_tool_workers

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
    return f"{(detect_hardware_profile() if profile is None else profile).jvm_xmx_gib}g"
def java_tool_options_heap_override(environ: Mapping[str, str] | None = None) -> str | None:
    if not (raw := ((os.environ if environ is None else environ).get("JAVA_TOOL_OPTIONS") or "").strip()):
        return None
    try:
        tokens = shlex.split(raw)
    except ValueError:
        tokens = raw.split()
    for token in reversed(tokens):
        cand = m.group(1) if (m := _JAVA_TOOL_XMX.fullmatch(token)) else (f"{m.group(1)}%" if (m := _JAVA_TOOL_MAX_RAM_PCT.fullmatch(token)) else None)
        if cand is not None:
            try:
                jvm_heap_argument(cand)
                return cand
            except ConfigurationError:
                continue
    return None
def resolve_jvm_max_heap(configured: str, *, profile: HardwareProfile, environ: Mapping[str, str] | None = None) -> str:
    text = configured.strip()
    return (java_tool_options_heap_override(environ) or default_jvm_max_heap(profile)) if text.lower() == "auto" else text
def jvm_heap_argument(value: str) -> str:
    text = value.strip()
    if text.lower() == "auto":
        return f"-Xmx{detect_hardware_profile().jvm_xmx_gib}g"
    if m := _HEAP_PERCENT.fullmatch(text):
        if not 1 <= float(m.group(1)) <= 95:
            raise ConfigurationError("ghidra.jvm_max_heap 的百分比必须在 1 到 95 之间")
        return f"-XX:MaxRAMPercentage={m.group(1)}"
    if m := _HEAP_ABSOLUTE.fullmatch(text):
        if int(m.group(1)) < 1:
            raise ConfigurationError("ghidra.jvm_max_heap 必须大于 0")
        return f"-Xmx{m.group(1)}{m.group(2)}"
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
    "ghidra": {"install_dir", "analysis_timeout_seconds", "jvm_max_heap", "tool_workers", "analysis_workers"},
    "server": {"host", "port", "public_url", "observability_enabled"},
    "storage": {"root", "input_root"},
    "transfer": {"ttl_seconds", "max_upload_bytes"},
}
_STDIO_REMOVED = "stdio 模式已移除，服务只运行 streamable-http；请删除{where}"
_MAX_WORKERS_RENAMED = "{where} 已更名为 ghidra.tool_workers（环境变量 GHIDRA_MCP_TOOL_WORKERS），分析任务另由 ghidra.analysis_workers 控制；请改用新名称"
def _read_toml(path: Path | None) -> dict[str, object]:
    if path is None or not path.exists():
        return {}
    with path.open("rb") as stream:
        doc = tomllib.load(stream)
    for sec, vals in doc.items():
        if sec not in _ALLOWED_KEYS:
            raise ConfigurationError(f"未知配置节 {sec}，来源 {path.name}")
        if not isinstance(vals, dict):
            raise ConfigurationError(f"配置节 {sec} 必须是表，来源 {path.name}")
        for key in vals:
            if sec == "server" and key == "transport":
                raise ConfigurationError(_STDIO_REMOVED.format(where=f"配置键 server.transport，来源 {path.name}"))
            if sec == "server" and key == "max_workers":
                raise ConfigurationError(_MAX_WORKERS_RENAMED.format(where=f"配置键 server.max_workers（{path.name}）"))
            if key not in _ALLOWED_KEYS[sec]:
                raise ConfigurationError(f"未知配置键 {sec}.{key}，来源 {path.name}")
    return doc
def _read_dotenv(path: Path | None) -> dict[str, str]:
    if path is None or not path.exists():
        return {}
    values: dict[str, str] = {}
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not (s := raw.strip()) or s.startswith("#"):
            continue
        k, sep, v = raw.partition("=")
        if not sep or not (k := k.strip()):
            raise ConfigurationError(f"无效 .env 行 {lineno}，来源 {path.name}")
        if k == "GHIDRA_MCP_AUTH_TOKEN":
            v = v[1:-1] if len(v) >= 2 and v[0] == v[-1] and v[0] in {'"', "'"} else v
        else:
            v = v.strip().strip('"').strip("'")
        values[k] = v
    return values
def _integer(value: object, *, key: str, low: int, high: int, label: str | None = None) -> int:
    try:
        num = int(value)
    except (TypeError, ValueError) as err:
        raise ConfigurationError(f"{key} 必须是整数，实际为 {value!r}") from err
    if not low <= num <= high:
        raise ConfigurationError(f"{key} 必须在 {label or f'{low} 到 {high}'} 之间")
    return num
def _boolean(value: object, *, key: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        if (n := value.strip().lower()) in {"1", "true", "yes", "on"}:
            return True
        if n in {"0", "false", "no", "off"}:
            return False
    raise ConfigurationError(f"{key} 必须是布尔值，实际为 {value!r}")
def _is_unspecified_host(hostname: str) -> bool:
    cand = hostname.removesuffix(".")
    try:
        addr = ip_address(cand)
        mapped = getattr(addr, "ipv4_mapped", None)
        return addr.is_unspecified or (mapped is not None and mapped.is_unspecified)
    except ValueError:
        try:
            return inet_aton(cand) == b"\0\0\0\0"
        except OSError:
            return False
def normalize_http_public_url(value: str | None) -> str:
    if value is None or not value.strip():
        raise ConfigurationError("必须设置 GHIDRA_MCP_PUBLIC_URL")
    try:
        p = urlsplit(value.strip())
        port = p.port
    except ValueError as err:
        raise ConfigurationError("GHIDRA_MCP_PUBLIC_URL 必须是有效的 HTTP(S) 根 URL") from err
    if (
        p.scheme not in {"http", "https"} or p.hostname is None or _is_unspecified_host(p.hostname)
        or p.username is not None or p.password is not None or p.path not in {"", "/"}
        or p.query or p.fragment or any(c.isspace() for c in p.netloc)
    ):
        raise ConfigurationError("GHIDRA_MCP_PUBLIC_URL 必须是有效的 HTTP(S) 根 URL")
    return f"{p.scheme}://{f'[{p.hostname}]' if ':' in p.hostname else p.hostname}" + (f":{port}" if port is not None else "")
def _usable_cpus() -> int: return detect_effective_cpus()
def default_tool_workers() -> int: return scale_tool_workers(_usable_cpus())
def default_analysis_workers() -> int: return scale_analysis_workers(_usable_cpus())
def load_settings(*, config_path: Path | None = Path("data/config/default.toml"), dotenv_path: Path | None = Path(".env"), environ: Mapping[str, str] | None = None) -> Settings:
    doc, dotenv, env = _read_toml(config_path), _read_dotenv(dotenv_path), (os.environ if environ is None else environ)
    for src in (env, dotenv):
        if "GHIDRA_MCP_TRANSPORT" in src:
            raise ConfigurationError(_STDIO_REMOVED.format(where="环境变量 GHIDRA_MCP_TRANSPORT"))
        if "GHIDRA_MCP_MAX_WORKERS" in src:
            raise ConfigurationError(_MAX_WORKERS_RENAMED.format(where="环境变量 GHIDRA_MCP_MAX_WORKERS"))
    server, ghidra, storage, transfer = (doc.get(k, {}) for k in ("server", "ghidra", "storage", "transfer"))
    assert all(isinstance(s, dict) for s in (server, ghidra, storage, transfer))
    def val(ek: str, sec: dict[str, object], tk: str, default: object) -> object: return env.get(ek, dotenv.get(ek, sec.get(tk, default)))
    auth_token = env.get("GHIDRA_MCP_AUTH_TOKEN", dotenv.get("GHIDRA_MCP_AUTH_TOKEN", "")) or None
    validate_http_auth_token(auth_token)
    in_v, inst_v = val("GHIDRA_MCP_INPUT_ROOT", storage, "input_root", ""), val("GHIDRA_INSTALL_DIR", ghidra, "install_dir", "")
    jvm_max_heap = str(val("GHIDRA_MCP_JVM_MAX_HEAP", ghidra, "jvm_max_heap", "auto")).strip()
    jvm_heap_argument(jvm_max_heap)
    return Settings(
        install_dir=Path(str(inst_v)).resolve() if inst_v else None,
        analysis_timeout_seconds=_integer(val("GHIDRA_MCP_ANALYSIS_TIMEOUT_SECONDS", ghidra, "analysis_timeout_seconds", 3600), key="ghidra.analysis_timeout_seconds", low=1, high=86400),
        jvm_max_heap=jvm_max_heap,
        tool_workers=_integer(val("GHIDRA_MCP_TOOL_WORKERS", ghidra, "tool_workers", default_tool_workers()), key="ghidra.tool_workers", low=1, high=128),
        analysis_workers=_integer(val("GHIDRA_MCP_ANALYSIS_WORKERS", ghidra, "analysis_workers", default_analysis_workers()), key="ghidra.analysis_workers", low=1, high=64),
        host=str(val("GHIDRA_MCP_HOST", server, "host", "127.0.0.1")),
        port=_integer(val("GHIDRA_MCP_PORT", server, "port", 8765), key="server.port", low=1, high=65535),
        storage_root=Path(str(val("GHIDRA_MCP_STORAGE_ROOT", storage, "root", "data/projects"))),
        input_root=Path(str(in_v)).resolve() if in_v else None,
        public_url=normalize_http_public_url(str(val("GHIDRA_MCP_PUBLIC_URL", server, "public_url", "")).strip()),
        auth_token=auth_token,
        transfer_ttl_seconds=_integer(val("GHIDRA_MCP_TRANSFER_TTL_SECONDS", transfer, "ttl_seconds", 900), key="transfer.ttl_seconds", low=60, high=86400),
        max_upload_bytes=_integer(val("GHIDRA_MCP_MAX_UPLOAD_BYTES", transfer, "max_upload_bytes", 4 * 1024**3), key="transfer.max_upload_bytes", low=1, high=64 * 1024**3, label="1 到 64 GiB"),
        observability_enabled=_boolean(val("GHIDRA_MCP_OBSERVABILITY_ENABLED", server, "observability_enabled", True), key="server.observability_enabled"),
    )
