from pathlib import Path
from types import SimpleNamespace

import pytest

VALID_ENV = {
    "GHIDRA_MCP_AUTH_TOKEN": "test-token-0123456789012345678901",
    "GHIDRA_MCP_PUBLIC_URL": "https://mcp.example",
}


def test_environment_overrides_dotenv_toml_and_defaults(tmp_path: Path) -> None:
    from ghidra_mcp.config import load_settings

    config = tmp_path / "settings.toml"
    config.write_text("[server]\nport = 7000\n", encoding="utf-8")
    dotenv = tmp_path / ".env"
    dotenv.write_text("GHIDRA_MCP_PORT=7001\n", encoding="utf-8")

    settings = load_settings(
        config_path=config,
        dotenv_path=dotenv,
        environ={**VALID_ENV, "GHIDRA_MCP_PORT": "7002"},
    )

    assert settings.port == 7002


def test_unknown_toml_key_reports_key_and_source(tmp_path: Path) -> None:
    from ghidra_mcp.config import ConfigurationError, load_settings

    config = tmp_path / "settings.toml"
    config.write_text("[server]\nporrt = 7000\n", encoding="utf-8")

    with pytest.raises(ConfigurationError, match=r"server\.porrt.*settings\.toml"):
        load_settings(config_path=config, dotenv_path=None, environ={})


def test_unimplemented_tool_groups_fail_instead_of_being_silently_ignored(tmp_path: Path) -> None:
    from ghidra_mcp.config import ConfigurationError, load_settings

    config = tmp_path / "settings.toml"
    config.write_text('[tools]\ngroups = ["advanced"]\n', encoding="utf-8")

    with pytest.raises(ConfigurationError, match=r"未知配置节 tools.*settings\.toml"):
        load_settings(config_path=config, dotenv_path=None, environ={})


def test_runtime_path_and_transport_are_validated_at_configuration_boundary(tmp_path: Path) -> None:
    from ghidra_mcp.config import load_settings

    install_dir = tmp_path / "ghidra"
    install_dir.mkdir()
    settings = load_settings(
        config_path=None,
        dotenv_path=None,
        environ={
            "GHIDRA_INSTALL_DIR": str(install_dir),
            "GHIDRA_MCP_AUTH_TOKEN": "test-token-0123456789012345678901",
            "GHIDRA_MCP_INPUT_ROOT": str(tmp_path),
            "GHIDRA_MCP_PUBLIC_URL": "https://mcp.example",
        },
    )
    assert settings.install_dir == install_dir.resolve()
    assert not hasattr(settings, "transport")


@pytest.mark.parametrize("value", ["stdio", "streamable-http", "websocket"])
def test_leftover_transport_setting_fails_loudly_from_every_source(
    tmp_path: Path, value: str
) -> None:
    from ghidra_mcp.config import ConfigurationError, load_settings

    config = tmp_path / "settings.toml"
    config.write_text(f'[server]\ntransport = "{value}"\n', encoding="utf-8")
    dotenv = tmp_path / ".env"
    dotenv.write_text(f"GHIDRA_MCP_TRANSPORT={value}\n", encoding="utf-8")

    with pytest.raises(ConfigurationError, match="stdio 模式已移除.*GHIDRA_MCP_TRANSPORT"):
        load_settings(
            config_path=None,
            dotenv_path=None,
            environ={**VALID_ENV, "GHIDRA_MCP_TRANSPORT": value},
        )
    with pytest.raises(ConfigurationError, match="stdio 模式已移除.*GHIDRA_MCP_TRANSPORT"):
        load_settings(config_path=None, dotenv_path=dotenv, environ=VALID_ENV)
    with pytest.raises(ConfigurationError, match=r"stdio 模式已移除.*server\.transport"):
        load_settings(config_path=config, dotenv_path=None, environ=VALID_ENV)


def test_transfer_settings_have_defaults_precedence_and_bounds(tmp_path: Path) -> None:
    from ghidra_mcp.config import ConfigurationError, load_settings

    default = load_settings(config_path=None, dotenv_path=None, environ=VALID_ENV)
    assert default.transfer_ttl_seconds == 900
    assert default.max_upload_bytes == 4 * 1024**3

    config = tmp_path / "settings.toml"
    config.write_text("[transfer]\nttl_seconds = 120\nmax_upload_bytes = 1000\n", encoding="utf-8")
    dotenv = tmp_path / ".env"
    dotenv.write_text("GHIDRA_MCP_TRANSFER_TTL_SECONDS=300\n", encoding="utf-8")
    configured = load_settings(
        config_path=config,
        dotenv_path=dotenv,
        environ={**VALID_ENV, "GHIDRA_MCP_MAX_UPLOAD_BYTES": "2000"},
    )
    assert configured.transfer_ttl_seconds == 300
    assert configured.max_upload_bytes == 2000

    for key, invalid in (
        ("GHIDRA_MCP_TRANSFER_TTL_SECONDS", "59"),
        ("GHIDRA_MCP_TRANSFER_TTL_SECONDS", "86401"),
        ("GHIDRA_MCP_MAX_UPLOAD_BYTES", "0"),
        ("GHIDRA_MCP_MAX_UPLOAD_BYTES", str(64 * 1024**3 + 1)),
        ("GHIDRA_MCP_MAX_UPLOAD_BYTES", "lots"),
    ):
        with pytest.raises(ConfigurationError, match="transfer"):
            load_settings(config_path=None, dotenv_path=None, environ={**VALID_ENV, key: invalid})
    assert (
        load_settings(
            config_path=None,
            dotenv_path=None,
            environ={**VALID_ENV, "GHIDRA_MCP_MAX_UPLOAD_BYTES": str(64 * 1024**3)},
        ).max_upload_bytes
        == 64 * 1024**3
    )


def test_http_requires_auth_token_and_input_root_is_optional(tmp_path: Path) -> None:
    from ghidra_mcp.config import ConfigurationError, load_settings

    with pytest.raises(ConfigurationError, match="GHIDRA_MCP_AUTH_TOKEN"):
        load_settings(
            config_path=None,
            dotenv_path=None,
            environ={},
        )

    with pytest.raises(ConfigurationError, match="32"):
        load_settings(
            config_path=None,
            dotenv_path=None,
            environ={
                "GHIDRA_MCP_AUTH_TOKEN": "short-token",
                "GHIDRA_MCP_INPUT_ROOT": str(tmp_path),
                "GHIDRA_MCP_PUBLIC_URL": "https://mcp.example",
            },
        )

    settings = load_settings(config_path=None, dotenv_path=None, environ=VALID_ENV)
    assert settings.input_root is None


@pytest.mark.parametrize(
    "auth_token",
    [" " + "x" * 32, "x" * 32 + " "],
)
def test_streamable_http_rejects_environment_token_with_edge_whitespace(
    tmp_path: Path, auth_token: str
) -> None:
    from ghidra_mcp.config import ConfigurationError, load_settings

    with pytest.raises(ConfigurationError, match="首尾空白"):
        load_settings(
            config_path=None,
            dotenv_path=None,
            environ={
                "GHIDRA_MCP_AUTH_TOKEN": auth_token,
                "GHIDRA_MCP_INPUT_ROOT": str(tmp_path),
                "GHIDRA_MCP_PUBLIC_URL": "https://mcp.example",
            },
        )


def test_streamable_http_requires_an_explicit_valid_public_url(tmp_path: Path) -> None:
    from ghidra_mcp.config import ConfigurationError, load_settings

    base = {
        "GHIDRA_MCP_AUTH_TOKEN": "test-token-0123456789012345678901",
        "GHIDRA_MCP_INPUT_ROOT": str(tmp_path),
    }
    with pytest.raises(ConfigurationError, match="GHIDRA_MCP_PUBLIC_URL"):
        load_settings(config_path=None, dotenv_path=None, environ=base)
    with pytest.raises(ConfigurationError, match="GHIDRA_MCP_PUBLIC_URL"):
        load_settings(
            config_path=None,
            dotenv_path=None,
            environ={**base, "GHIDRA_MCP_PUBLIC_URL": "file:///tmp/mcp"},
        )

    settings = load_settings(
        config_path=None,
        dotenv_path=None,
        environ={**base, "GHIDRA_MCP_PUBLIC_URL": "https://mcp.example/"},
    )

    assert settings.public_url == "https://mcp.example"


@pytest.mark.parametrize(
    "public_url",
    [
        "http://[0:0:0:0:0:0:0:0]",
        "http://0",
        "http://0x0",
        "http://0000",
        "http://0.0.0.0.",
    ],
)
def test_public_url_rejects_semantically_unspecified_hosts(public_url: str) -> None:
    from ghidra_mcp.config import ConfigurationError, normalize_http_public_url

    with pytest.raises(ConfigurationError, match="GHIDRA_MCP_PUBLIC_URL"):
        normalize_http_public_url(public_url)


def test_unspecified_host_checks_mapped_ipv4_semantics(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ghidra_mcp.config as config

    mapped_zero = SimpleNamespace(is_unspecified=True)
    python_312_address = SimpleNamespace(
        is_unspecified=False,
        ipv4_mapped=mapped_zero,
    )
    monkeypatch.setattr(config, "ip_address", lambda _: python_312_address)

    assert config._is_unspecified_host("::ffff:0.0.0.0") is True


def test_public_url_rejects_mapped_ipv4_unspecified_across_python_versions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ghidra_mcp.config as config

    mapped_zero = SimpleNamespace(is_unspecified=True)
    python_312_address = SimpleNamespace(
        is_unspecified=False,
        ipv4_mapped=mapped_zero,
    )
    monkeypatch.setattr(config, "ip_address", lambda _: python_312_address)

    with pytest.raises(config.ConfigurationError, match="GHIDRA_MCP_PUBLIC_URL"):
        config.normalize_http_public_url("http://[::ffff:0.0.0.0]")


@pytest.mark.parametrize(
    ("public_url", "expected"),
    [
        ("http://127.0.0.1", "http://127.0.0.1"),
        ("http://[::1]:8765", "http://[::1]:8765"),
        ("http://LOCALHOST", "http://localhost"),
        ("https://10.0.5.31", "https://10.0.5.31"),
        ("https://203.0.113.1", "https://203.0.113.1"),
        ("https://mcp.example", "https://mcp.example"),
        ("http://10.0.5.31", "http://10.0.5.31"),
        ("http://172.16.0.10:8765", "http://172.16.0.10:8765"),
        ("http://MCP.example", "http://mcp.example"),
    ],
)
def test_public_url_accepts_http_and_https_for_any_host(public_url: str, expected: str) -> None:
    from ghidra_mcp.config import normalize_http_public_url

    assert normalize_http_public_url(public_url) == expected


def test_auth_token_is_loaded_from_dotenv_but_never_exposed_by_repr(tmp_path: Path) -> None:
    from ghidra_mcp.config import load_settings

    dotenv = tmp_path / ".env"
    dotenv.write_text(
        f"GHIDRA_MCP_AUTH_TOKEN=private-test-token-0123456789012345\n"
        f"GHIDRA_MCP_INPUT_ROOT={tmp_path}\nGHIDRA_MCP_PUBLIC_URL=https://mcp.example\n",
        encoding="utf-8",
    )

    settings = load_settings(
        config_path=None,
        dotenv_path=dotenv,
        environ={},
    )

    assert settings.auth_token == "private-test-token-0123456789012345"
    assert settings.input_root == tmp_path.resolve()
    assert "private-test-token-0123456789012345" not in repr(settings)


@pytest.mark.parametrize(
    "assignment",
    [
        "GHIDRA_MCP_AUTH_TOKEN= " + "x" * 32,
        "GHIDRA_MCP_AUTH_TOKEN=" + "x" * 32 + " ",
    ],
)
def test_streamable_http_rejects_unquoted_dotenv_token_with_edge_whitespace(
    tmp_path: Path, assignment: str
) -> None:
    from ghidra_mcp.config import ConfigurationError, load_settings

    dotenv = tmp_path / ".env"
    dotenv.write_text(
        f"{assignment}\nGHIDRA_MCP_INPUT_ROOT={tmp_path}\n"
        "GHIDRA_MCP_PUBLIC_URL=https://mcp.example\n",
        encoding="utf-8",
    )

    with pytest.raises(ConfigurationError, match="首尾空白"):
        load_settings(
            config_path=None,
            dotenv_path=dotenv,
            environ={},
        )


@pytest.mark.parametrize("quote", ['"', "'"])
def test_streamable_http_accepts_dotenv_token_with_matching_outer_quotes(
    tmp_path: Path, quote: str
) -> None:
    from ghidra_mcp.config import load_settings

    token = "quoted-test-token-0123456789012345"
    dotenv = tmp_path / ".env"
    dotenv.write_text(
        f"GHIDRA_MCP_AUTH_TOKEN={quote}{token}{quote}\n"
        f"GHIDRA_MCP_INPUT_ROOT={tmp_path}\n"
        "GHIDRA_MCP_PUBLIC_URL=https://mcp.example\n",
        encoding="utf-8",
    )

    settings = load_settings(
        config_path=None,
        dotenv_path=dotenv,
        environ={},
    )

    assert settings.auth_token == token


@pytest.mark.parametrize(
    "quoted_token",
    ['" ' + "x" * 32 + '"', '"' + "x" * 32 + ' "'],
)
def test_streamable_http_rejects_dotenv_token_with_whitespace_inside_quotes(
    tmp_path: Path, quoted_token: str
) -> None:
    from ghidra_mcp.config import ConfigurationError, load_settings

    dotenv = tmp_path / ".env"
    dotenv.write_text(
        f"GHIDRA_MCP_AUTH_TOKEN={quoted_token}\n"
        f"GHIDRA_MCP_INPUT_ROOT={tmp_path}\n"
        "GHIDRA_MCP_PUBLIC_URL=https://mcp.example\n",
        encoding="utf-8",
    )

    with pytest.raises(ConfigurationError, match="首尾空白"):
        load_settings(
            config_path=None,
            dotenv_path=dotenv,
            environ={},
        )


def test_input_root_uses_environment_dotenv_toml_precedence(tmp_path: Path) -> None:
    from ghidra_mcp.config import load_settings

    toml_root = tmp_path / "toml"
    dotenv_root = tmp_path / "dotenv"
    environment_root = tmp_path / "environment"
    config = tmp_path / "settings.toml"
    config.write_text(f'[storage]\ninput_root = "{toml_root}"\n', encoding="utf-8")
    dotenv = tmp_path / ".env"
    dotenv.write_text(f"GHIDRA_MCP_INPUT_ROOT={dotenv_root}\n", encoding="utf-8")

    settings = load_settings(
        config_path=config,
        dotenv_path=dotenv,
        environ={**VALID_ENV, "GHIDRA_MCP_INPUT_ROOT": str(environment_root)},
    )

    assert settings.input_root == environment_root.resolve()


@pytest.mark.parametrize(
    ("cpus", "tools", "analysis"),
    [(1, 6, 2), (8, 6, 4), (12, 9, 6), (32, 24, 16), (64, 48, 32), (128, 48, 32)],
)
def test_worker_defaults_scale_with_usable_cpus(
    monkeypatch: pytest.MonkeyPatch, cpus: int, tools: int, analysis: int
) -> None:
    from ghidra_mcp import config

    monkeypatch.setattr(config, "_usable_cpus", lambda: cpus)
    settings = config.load_settings(config_path=None, dotenv_path=None, environ=VALID_ENV)

    assert (settings.tool_workers, settings.analysis_workers) == (tools, analysis)


@pytest.mark.parametrize(
    ("cpus", "tools", "analysis"),
    [(8, 6, 4), (16, 12, 8), (32, 24, 16)],
)
def test_default_toml_does_not_override_cpu_scaled_worker_defaults(
    monkeypatch: pytest.MonkeyPatch, cpus: int, tools: int, analysis: int
) -> None:
    from ghidra_mcp import config

    default_toml = Path(__file__).resolve().parents[1] / "data" / "config" / "default.toml"
    monkeypatch.setattr(config, "_usable_cpus", lambda: cpus)
    settings = config.load_settings(config_path=default_toml, dotenv_path=None, environ=VALID_ENV)

    assert (settings.tool_workers, settings.analysis_workers) == (tools, analysis)


def test_tool_workers_is_configurable_but_bounded() -> None:
    from ghidra_mcp.config import ConfigurationError, load_settings

    configured = load_settings(
        config_path=None,
        dotenv_path=None,
        environ={**VALID_ENV, "GHIDRA_MCP_TOOL_WORKERS": "128", "GHIDRA_MCP_ANALYSIS_WORKERS": "64"},
    )

    assert configured.tool_workers == 128
    assert configured.analysis_workers == 64
    for invalid in ("0", "129", "many"):
        with pytest.raises(ConfigurationError, match="tool_workers"):
            load_settings(
                config_path=None,
                dotenv_path=None,
                environ={**VALID_ENV, "GHIDRA_MCP_TOOL_WORKERS": invalid},
            )
    for invalid in ("0", "65", "many"):
        with pytest.raises(ConfigurationError, match="analysis_workers"):
            load_settings(
                config_path=None,
                dotenv_path=None,
                environ={**VALID_ENV, "GHIDRA_MCP_ANALYSIS_WORKERS": invalid},
            )


def test_removed_max_workers_names_the_replacement_in_every_source(tmp_path: Path) -> None:
    """main's GHIDRA_MCP_MAX_WORKERS became tool_workers plus analysis_workers."""

    from ghidra_mcp.config import ConfigurationError, load_settings

    dotenv = tmp_path / ".env"
    dotenv.write_text("GHIDRA_MCP_MAX_WORKERS=2\n", encoding="utf-8")
    toml = tmp_path / "config.toml"
    toml.write_text("[server]\nmax_workers = 2\n", encoding="utf-8")
    sources = (
        {
            "config_path": None,
            "dotenv_path": None,
            "environ": {**VALID_ENV, "GHIDRA_MCP_MAX_WORKERS": "2"},
        },
        {"config_path": None, "dotenv_path": dotenv, "environ": VALID_ENV},
        {"config_path": toml, "dotenv_path": None, "environ": VALID_ENV},
    )
    for source in sources:
        with pytest.raises(ConfigurationError, match="GHIDRA_MCP_TOOL_WORKERS") as raised:
            load_settings(**source)
        assert "analysis_workers" in str(raised.value)


def test_analysis_timeout_is_configurable_but_bounded() -> None:
    from ghidra_mcp.config import ConfigurationError, load_settings

    default = load_settings(config_path=None, dotenv_path=None, environ=VALID_ENV)
    configured = load_settings(
        config_path=None,
        dotenv_path=None,
        environ={**VALID_ENV, "GHIDRA_MCP_ANALYSIS_TIMEOUT_SECONDS": "17"},
    )

    assert default.analysis_timeout_seconds == 3600
    assert configured.analysis_timeout_seconds == 17
    for invalid in ("0", "86401"):
        with pytest.raises(ConfigurationError, match="analysis_timeout_seconds"):
            load_settings(
                config_path=None,
                dotenv_path=None,
                environ={**VALID_ENV, "GHIDRA_MCP_ANALYSIS_TIMEOUT_SECONDS": invalid},
            )
