"""Streamable HTTP & stdio MCP server exposing the 3 high-leverage triage tools."""

from __future__ import annotations

import argparse
import asyncio
import hmac
import json
import os
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any

import uvicorn
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from starlette.applications import Starlette
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Mount, Route

from . import __version__
from .config import DEFAULT_CONFIG_FILE, TriageConfig
from .decision_client import GeminiDecisionClient
from .ghidra_client import GhidraMCPClient
from .rules import list_rulesets
from .triage import TriageEngine

_DEFAULT_CONFIG_TEMPLATE = (
    "GHIDRA_MCP_URL=http://127.0.0.1:8765/mcp\n"
    "GHIDRA_MCP_AUTH_TOKEN=\n"
    "GEMINI_API_KEY=\n"
    "# Required (>= 32 UTF-8 bytes) when running --http on a non-loopback TRIAGE_MCP_HOST:\n"
    "# TRIAGE_MCP_AUTH_TOKEN=\n"
)


def build_mcp_server(engine: TriageEngine) -> FastMCP:
    mcp = FastMCP("ghidra-triage-mcp")
    read_only = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True)

    @mcp.tool(
        name="triage_rank_functions",
        description=(
            "使用 gemini-decision-1 对 ghidra-mcp 中的候选函数做 1-5 级单次前向打分，"
            "返回按分数与置信度排序的 Top K 函数地址，帮外部 AI 快速锁定精读入口。"
        ),
        annotations=read_only,
    )
    async def triage_rank_functions(
        program_id: str,
        goal: str,
        name_filter: str | None = None,
        max_candidates: int = 200,
        offset: int = 0,
        candidates: list[dict[str, Any]] | None = None,
        top_k: int = 30,
        min_score: float = 0.0,
    ) -> dict[str, Any]:
        return await engine.rank_functions(
            program_id=program_id,
            goal=goal,
            name_filter=name_filter,
            max_candidates=max_candidates,
            offset=offset,
            candidates=candidates,
            top_k=top_k,
            min_score=min_score,
        )

    @mcp.tool(
        name="triage_filter_findings",
        description=(
            "接在 security_scan 之后，用 gemini-decision-1 并发判别真阳性概率与置信度，"
            "将高置信真阳性（kept）、待复核（needs_review）与误报（filtered_out）清晰分离。"
        ),
        annotations=read_only,
    )
    async def triage_filter_findings(
        program_id: str,
        findings: list[dict[str, Any]] | None = None,
        categories: list[str] | None = None,
        min_true_positive_prob: float = 0.5,
        min_confidence: float = 0.6,
        include_decompile: bool = False,
        max_findings: int = 100,
    ) -> dict[str, Any]:
        return await engine.filter_findings(
            program_id=program_id,
            findings=findings,
            categories=categories,
            min_true_positive_prob=min_true_positive_prob,
            min_confidence=min_confidence,
            include_decompile=include_decompile,
            max_findings=max_findings,
        )

    @mcp.tool(
        name="triage_behavior_matrix",
        description=(
            "聚合 ghidra-mcp 的静态元数据、导入导出、字符串与安全扫描结果，通过 gemini-decision-1 "
            "单次前向并行评估安全/逆向规则矩阵（默认 mobile_security），返回带校准概率的行为画像。"
        ),
        annotations=read_only,
    )
    async def triage_behavior_matrix(
        program_id: str,
        ruleset: str = "mobile_security",
        custom_rules: list[dict[str, Any]] | None = None,
        min_probability: float = 0.5,
        file_id: str | None = None,
    ) -> dict[str, Any]:
        return await engine.behavior_matrix(
            program_id=program_id,
            ruleset=ruleset,
            custom_rules=custom_rules,
            min_probability=min_probability,
            file_id=file_id,
        )

    return mcp


class _BearerAuthMiddleware(BaseHTTPMiddleware):
    def __init__(self, app: Any, token: str) -> None:
        super().__init__(app)
        self._expected = f"Bearer {token}"

    async def dispatch(self, request: Request, call_next: Any) -> Response:
        if request.url.path == "/health":
            return await call_next(request)
        provided = request.headers.get("authorization", "")
        if not hmac.compare_digest(provided, self._expected):
            return JSONResponse({"error": "unauthorized"}, status_code=401)
        return await call_next(request)


def _build_engine(
    config: TriageConfig,
) -> tuple[TriageEngine, GhidraMCPClient, GeminiDecisionClient]:
    ghidra = GhidraMCPClient(
        base_url=config.ghidra_mcp_url,
        auth_token=config.ghidra_mcp_auth_token,
        timeout_seconds=config.ghidra_timeout_seconds,
    )
    decisions = GeminiDecisionClient(
        api_key=config.gemini_api_key,
        decisions_url=config.decisions_url,
        model=config.decision_model,
        timeout_seconds=config.decision_timeout_seconds,
        max_concurrent_requests=config.max_concurrent_requests,
    )
    engine = TriageEngine(ghidra=ghidra, decisions=decisions, rules_dir=config.rules_dir)
    return engine, ghidra, decisions


def build_http_app(config: TriageConfig) -> Starlette:
    config.validate_for_http()
    engine, ghidra, decisions = _build_engine(config)
    mcp = build_mcp_server(engine)
    mcp_app = mcp.streamable_http_app()

    @asynccontextmanager
    async def lifespan(_app: Starlette):
        try:
            async with mcp.session_manager.run():
                yield
        finally:
            try:
                await ghidra.aclose()
            finally:
                await decisions.aclose()

    async def health(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "status": "ok",
                "service": "ghidra-triage-mcp",
                "version": __version__,
                "model": config.decision_model,
                "rulesets": sorted(list_rulesets(config.rules_dir)),
            }
        )

    app = Starlette(
        routes=[
            Route("/health", health, methods=["GET"]),
            Mount("/", app=mcp_app),
        ],
        lifespan=lifespan,
    )
    if config.auth_token:
        app.add_middleware(_BearerAuthMiddleware, token=config.auth_token)
    return app


async def run_stdio(config: TriageConfig) -> None:
    """Run stdio MCP transport and guarantee AsyncClient teardown on exit."""

    engine, ghidra, decisions = _build_engine(config)
    mcp = build_mcp_server(engine)
    try:
        await mcp.run_stdio_async()
    finally:
        try:
            await ghidra.aclose()
        finally:
            await decisions.aclose()


def _write_default_config(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(_DEFAULT_CONFIG_TEMPLATE)
    except BaseException:
        with suppress(OSError):
            path.unlink()
        raise


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        prog="ghidra-triage-mcp",
        description="Sidecar MCP for ghidra-mcp + gemini-decision-1 (stdio default, --http mode).",
    )
    parser.add_argument(
        "--http",
        action="store_true",
        help="Run as Streamable HTTP server instead of stdio (for Docker or shared LAN).",
    )
    parser.add_argument(
        "--init",
        action="store_true",
        help="Create ~/.config/ghidra-triage-mcp/config.env and print MCP client config snippet.",
    )
    parser.add_argument(
        "--config-file",
        type=Path,
        default=None,
        help="Optional custom config.env path (default: ~/.config/ghidra-triage-mcp/config.env).",
    )
    args = parser.parse_args(argv)

    cfg_path = args.config_file or DEFAULT_CONFIG_FILE
    if args.init:
        _write_default_config(cfg_path)
        snippet = {"mcpServers": {"ghidra-triage": {"command": "ghidra-triage-mcp"}}}
        print(f"配置文件已就绪（chmod 600）：{cfg_path}")
        print("填入 GHIDRA_MCP_AUTH_TOKEN 和 GEMINI_API_KEY 后，所有本机 AI 工具加这一段即可：\n")
        print(json.dumps(snippet, indent=2))
        return

    is_http = args.http or os.environ.get("TRIAGE_MCP_TRANSPORT", "").strip().lower() == "http"
    config = TriageConfig.from_env(config_file=cfg_path, http_mode=is_http)
    if is_http:
        app = build_http_app(config)
        uvicorn.run(app, host=config.host, port=config.port, log_level="info")
        return

    asyncio.run(run_stdio(config))


if __name__ == "__main__":
    main()
