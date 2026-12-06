"""把本地工具注册表绑定到 FastMCP。"""

from __future__ import annotations

import asyncio
from concurrent.futures import Future, ThreadPoolExecutor
from functools import wraps
from hashlib import sha256
import hmac
from importlib.metadata import PackageNotFoundError, version as package_version
import inspect
import json
import os
from pathlib import Path
import subprocess
from typing import Any, Callable

from mcp.server.fastmcp import FastMCP
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from .concurrency import ProgramLocks
from .files import FileTransfer
from .registry import ToolDefinition, ToolRegistry
from .transfer_routes import register_transfer_routes


class GhidraToolExecutor:
    """有界的 JVM 工作线程池；同一程序的串行由 ``ProgramLocks`` 保证，而不是靠单线程。"""

    def __init__(self, *, max_workers: int = 4, name: str = "ghidra-mcp") -> None:
        if max_workers < 1:
            raise ValueError("max_workers 必须大于或等于 1")
        self.max_workers = max_workers
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix=name)

    def submit(self, function: Any, *args: Any, **kwargs: Any) -> Future[Any]:
        return self._executor.submit(function, *args, **kwargs)

    async def run(self, function: Any, *args: Any, **kwargs: Any) -> Any:
        return await asyncio.wrap_future(self.submit(function, *args, **kwargs))

    def run_sync(self, function: Any, *args: Any, **kwargs: Any) -> Any:
        return self._executor.submit(function, *args, **kwargs).result()

    def shutdown(self) -> None:
        self._executor.shutdown(wait=True)


class ControlToolExecutor:
    """隔离短控制操作，避免同步处理阻塞 MCP 事件循环。"""

    def __init__(self, *, max_workers: int = 4) -> None:
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="ghidra-mcp-control",
        )

    async def run(self, function: Any, *args: Any, **kwargs: Any) -> Any:
        future = self._executor.submit(function, *args, **kwargs)
        return await asyncio.wrap_future(future)

    def shutdown(self) -> None:
        self._executor.shutdown(wait=True)


def _program_id_argument(
    tool: ToolDefinition, args: tuple[Any, ...], kwargs: dict[str, Any]
) -> str:
    bound = inspect.signature(tool.handler).bind(*args, **kwargs)
    return str(bound.arguments["program_id"])


def _async_handler(
    tool: ToolDefinition,
    executor: GhidraToolExecutor,
    control_executor: ControlToolExecutor,
    locks: ProgramLocks,
    program_guard: Callable[[str], None] | None,
) -> Any:
    """控制类直通；程序级工具先排队取得该程序的回合，再占用一个工作线程。"""

    @wraps(tool.handler)
    async def wrapped(*args: Any, **kwargs: Any) -> Any:
        if tool.execution_lane == "control":
            return await control_executor.run(tool.handler, *args, **kwargs)
        if tool.scope == "workspace":
            return await executor.run(tool.handler, *args, **kwargs)
        program_id = _program_id_argument(tool, args, kwargs)
        if program_guard is not None:
            program_guard(program_id)
        async with locks.hold_async(program_id):
            if program_guard is not None:
                # 排队期间可能有人为该程序创建了分析任务。
                program_guard(program_id)
            return await executor.run(tool.handler, *args, **kwargs)

    return wrapped


class StaticTokenVerifier(TokenVerifier):
    """验证部署者通过环境变量提供的单一 Bearer token。"""

    def __init__(self, expected_token: str) -> None:
        self._expected_token = expected_token.encode("utf-8")

    async def verify_token(self, token: str) -> AccessToken | None:
        if not hmac.compare_digest(token.encode("utf-8"), self._expected_token):
            return None
        return AccessToken(
            token=token,
            client_id="ghidra-mcp",
            scopes=["mcp"],
            subject="configured-client",
        )


def _schema_version(registry: ToolRegistry) -> str:
    contracts = [
        {
            "name": tool.name,
            "description": tool.description,
            "signature": str(inspect.signature(tool.handler)),
            "contract_version": tool.contract_version,
            "execution_lane": tool.execution_lane,
            "scope": tool.scope,
            "annotations": (
                tool.annotations.model_dump(exclude_none=True)
                if tool.annotations is not None
                else None
            ),
        }
        for tool in registry.enabled_tools()
    ]
    encoded = json.dumps(contracts, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return sha256(encoded).hexdigest()[:16]


def _runtime_version() -> str:
    try:
        return package_version("ghidra-mcp")
    except PackageNotFoundError:
        return "unknown"


def _git_commit() -> str:
    configured = os.environ.get("GHIDRA_MCP_GIT_COMMIT", "").strip()
    if configured:
        return configured
    try:
        result = subprocess.run(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=Path(__file__).resolve().parent,
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return result.stdout.strip() or "unknown"


def create_mcp_app(
    registry: ToolRegistry,
    *,
    host: str,
    port: int,
    auth_token: str | None = None,
    public_url: str | None = None,
    version: str | None = None,
    git_commit: str | None = None,
    tool_executor: GhidraToolExecutor | None = None,
    control_executor: ControlToolExecutor | None = None,
    program_locks: ProgramLocks | None = None,
    program_guard: Callable[[str], None] | None = None,
    transfer: FileTransfer,
) -> FastMCP:
    auth = None
    verifier = None
    if auth_token is not None:
        if public_url is None:
            raise ValueError("启用 HTTP 鉴权时必须提供 public_url")
        base_url = public_url.rstrip("/")
        auth = AuthSettings(
            issuer_url=base_url,
            resource_server_url=f"{base_url}/mcp",
            required_scopes=["mcp"],
            # 单一静态 Bearer token 不携带 RFC 8707 resource；StaticTokenVerifier 即受众校验点。
            validate_token_resource=False,
        )
        verifier = StaticTokenVerifier(auth_token)
    app = FastMCP(
        "ghidra-mcp",
        host=host,
        port=port,
        auth=auth,
        token_verifier=verifier,
    )
    executor = tool_executor or GhidraToolExecutor()
    controls = control_executor or ControlToolExecutor()
    locks = program_locks or ProgramLocks()
    for tool in registry.enabled_tools():
        app.tool(
            name=tool.name,
            description=tool.description,
            annotations=tool.annotations,
        )(_async_handler(tool, executor, controls, locks, program_guard))

    health_payload = {
        "status": "ok",
        "version": version or _runtime_version(),
        "git_commit": git_commit or _git_commit(),
        "schema_version": _schema_version(registry),
    }

    @app.custom_route("/health", methods=["GET"], include_in_schema=False)
    async def health(_request: Request) -> Response:
        return JSONResponse(health_payload)

    register_transfer_routes(app, transfer)

    return app
