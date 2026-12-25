"""Configuration loading and strict boundary validation."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_DECISIONS_URL = "https://generativelanguage.googleapis.com/v1beta/decisions"
DEFAULT_DECISION_MODEL = "gemini-decision-1"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8770
DEFAULT_HTTP_TIMEOUT_SECONDS = 60.0
DEFAULT_DECISION_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_CONCURRENT_REQUESTS = 4
MIN_HTTP_AUTH_TOKEN_BYTES = 32
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
DEFAULT_CONFIG_FILE = Path.home() / ".config" / "ghidra-triage-mcp" / "config.env"


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse a simple KEY=VALUE config.env file with symmetric outer-quote stripping."""

    if not path.is_file():
        return {}
    parsed: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        key = key.strip()
        v = raw_value.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in {'"', "'"}:
            v = v[1:-1]
        if key:
            parsed[key] = v
    return parsed


class ConfigError(ValueError):
    """Raised when required sidecar configuration is missing or invalid."""


def is_loopback_host(host: str) -> bool:
    normalized = host.strip().lower()
    if normalized.startswith("[") and normalized.endswith("]"):
        normalized = normalized[1:-1]
    return normalized in LOOPBACK_HOSTS


def validate_http_binding_auth(host: str, auth_token: str | None) -> None:
    """Fail closed when --http binds a non-loopback address without a >=32-byte token."""

    if is_loopback_host(host):
        return
    if auth_token is None or not auth_token.strip():
        raise ConfigError(
            f"非回环地址绑定 ({host!r}) 必须设置 TRIAGE_MCP_AUTH_TOKEN"
            f"（至少 {MIN_HTTP_AUTH_TOKEN_BYTES} 字节）"
        )
    if len(auth_token.encode("utf-8")) < MIN_HTTP_AUTH_TOKEN_BYTES:
        raise ConfigError(
            f"TRIAGE_MCP_AUTH_TOKEN 至少需要 {MIN_HTTP_AUTH_TOKEN_BYTES} 个 UTF-8 字节"
        )


def _require_nonempty(env: Mapping[str, str], key: str) -> str:
    value = env.get(key, "").strip()
    if not value:
        raise ConfigError(f"缺少必填环境变量 {key}")
    return value


def _positive_int(env: Mapping[str, str], key: str, default: int, *, minimum: int = 1) -> int:
    raw = env.get(key, "").strip()
    if not raw:
        return default
    try:
        parsed = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{key} 必须是整数，收到 {raw!r}") from exc
    if parsed < minimum:
        raise ConfigError(f"{key} 必须 >= {minimum}，收到 {parsed}")
    return parsed


def _positive_float(env: Mapping[str, str], key: str, default: float) -> float:
    raw = env.get(key, "").strip()
    if not raw:
        return default
    try:
        parsed = float(raw)
    except ValueError as exc:
        raise ConfigError(f"{key} 必须是数字，收到 {raw!r}") from exc
    if parsed <= 0:
        raise ConfigError(f"{key} 必须 > 0，收到 {parsed}")
    return parsed


@dataclass(frozen=True, slots=True)
class TriageConfig:
    ghidra_mcp_url: str
    ghidra_mcp_auth_token: str = field(repr=False)
    gemini_api_key: str = field(repr=False)
    decisions_url: str = DEFAULT_DECISIONS_URL
    decision_model: str = DEFAULT_DECISION_MODEL
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    auth_token: str | None = field(default=None, repr=False)
    rules_dir: Path | None = None
    ghidra_timeout_seconds: float = DEFAULT_HTTP_TIMEOUT_SECONDS
    decision_timeout_seconds: float = DEFAULT_DECISION_TIMEOUT_SECONDS
    max_concurrent_requests: int = DEFAULT_MAX_CONCURRENT_REQUESTS

    def validate_for_http(self) -> None:
        validate_http_binding_auth(self.host, self.auth_token)

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str] | None = None,
        *,
        config_file: Path | None = DEFAULT_CONFIG_FILE,
        http_mode: bool = False,
    ) -> TriageConfig:
        file_values = parse_env_file(config_file) if config_file is not None else {}
        runtime_env = os.environ if env is None else env
        source: dict[str, str] = {**file_values, **{k: v for k, v in runtime_env.items() if v}}
        ghidra_url = _require_nonempty(source, "GHIDRA_MCP_URL")
        if not ghidra_url.startswith(("http://", "https://")):
            raise ConfigError(f"GHIDRA_MCP_URL 必须以 http:// 或 https:// 开头：{ghidra_url!r}")
        ghidra_token = _require_nonempty(source, "GHIDRA_MCP_AUTH_TOKEN")
        gemini_key = _require_nonempty(source, "GEMINI_API_KEY")

        decisions_url = source.get("GEMINI_DECISIONS_URL", "").strip() or DEFAULT_DECISIONS_URL
        if not decisions_url.startswith(("http://", "https://")):
            raise ConfigError(
                f"GEMINI_DECISIONS_URL 必须以 http:// 或 https:// 开头：{decisions_url!r}"
            )
        decision_model = source.get("GEMINI_DECISION_MODEL", "").strip() or DEFAULT_DECISION_MODEL
        host = source.get("TRIAGE_MCP_HOST", "").strip() or DEFAULT_HOST
        port = _positive_int(source, "TRIAGE_MCP_PORT", DEFAULT_PORT, minimum=1)
        if port > 65535:
            raise ConfigError(f"TRIAGE_MCP_PORT 必须在 1..65535 之间，收到 {port}")

        auth_token = source.get("TRIAGE_MCP_AUTH_TOKEN", "").strip() or None
        rules_raw = source.get("TRIAGE_MCP_RULES_DIR", "").strip()
        rules_dir = Path(rules_raw).expanduser() if rules_raw else None

        cfg = cls(
            ghidra_mcp_url=ghidra_url,
            ghidra_mcp_auth_token=ghidra_token,
            gemini_api_key=gemini_key,
            decisions_url=decisions_url,
            decision_model=decision_model,
            host=host,
            port=port,
            auth_token=auth_token,
            rules_dir=rules_dir,
            ghidra_timeout_seconds=_positive_float(
                source, "TRIAGE_GHIDRA_TIMEOUT_SECONDS", DEFAULT_HTTP_TIMEOUT_SECONDS
            ),
            decision_timeout_seconds=_positive_float(
                source, "TRIAGE_DECISION_TIMEOUT_SECONDS", DEFAULT_DECISION_TIMEOUT_SECONDS
            ),
            max_concurrent_requests=_positive_int(
                source, "TRIAGE_MAX_CONCURRENT_REQUESTS", DEFAULT_MAX_CONCURRENT_REQUESTS
            ),
        )
        if http_mode or source.get("TRIAGE_MCP_TRANSPORT", "").strip().lower() == "http":
            cfg.validate_for_http()
        return cfg
