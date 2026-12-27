"""Async Streamable HTTP MCP client for calling upstream ghidra-mcp."""

from __future__ import annotations

import asyncio
import json
import re
from typing import Any

import httpx

from . import __version__

_SSE_LINE_SPLIT_RE = re.compile(r"\r\n|\n|\r")
_SSE_FIELD_NAMES = frozenset({"data", "event", "id", "retry"})
_SSE_EXTENSION_FIELD_RE = re.compile(r"^[^\s:\"'{\[\]}\x00-\x1f][^:\"'{\[\]}\x00-\x1f]*$")

DEFAULT_FACADE_TOOLS = frozenset({
    "workspace",
    "decompile",
    "inspect",
    "search",
    "edit",
    "ghidra_exec",
})


class GhidraMCPClientError(RuntimeError):
    """Raised when an upstream ghidra-mcp RPC or tool call fails."""


def _is_notification_frame(frame: dict[str, Any]) -> bool:
    method = frame.get("method")
    return (
        isinstance(method, str)
        and ("result" not in frame and "error" not in frame)
        and (method.startswith("notifications/") or "id" not in frame)
    )


def _is_sse_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    return content_type.split(";", 1)[0].strip().lower() == "text/event-stream"


def _is_json_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type == "application/json" or media_type.endswith("+json")


def _is_sse_line(line: str) -> bool:
    """Return True when a non-empty line is a valid WHATWG §9.2.6 comment or field line."""

    if line.startswith(":"):
        return True
    if ":" in line:
        field = line.split(":", 1)[0]
        return field in _SSE_FIELD_NAMES or bool(_SSE_EXTENSION_FIELD_RE.match(field))
    return line in _SSE_FIELD_NAMES


def _is_sse_stream(text: str) -> bool:
    """Return True when the body is a WHATWG §9.2.6 SSE stream (including extension fields)."""

    stripped = text.lstrip()
    if not stripped or stripped[0] in ("{", "[", '"'):
        return False
    non_empty = [line for line in _SSE_LINE_SPLIT_RE.split(text) if line]
    if not non_empty:
        return False
    first = non_empty[0]
    if _is_sse_line(first):
        return True
    if first not in ("true", "false", "null") and any(_is_sse_line(ln) for ln in non_empty[1:]):
        return True
    return False


def _parse_sse_events(text: str) -> list[tuple[str, str]]:
    """Parse a WHATWG §9.2.6 SSE stream into ``(event_type, joined_data)`` frames.

    Events are dispatched strictly on blank lines; any trailing unterminated event at EOF
    is discarded per WHATWG HTML Living Standard §9.2.6.
    """

    body = text[1:] if text.startswith("\ufeff") else text
    lines = _SSE_LINE_SPLIT_RE.split(body)
    if body.endswith(("\r\n", "\n", "\r")):
        lines.pop()

    events: list[tuple[str, str]] = []
    event_type = ""
    data_lines: list[str] = []

    def _dispatch() -> None:
        nonlocal event_type, data_lines
        if data_lines:
            events.append((event_type or "message", "\n".join(data_lines)))
            data_lines = []
        event_type = ""

    for line in lines:
        if line == "":
            _dispatch()
            continue
        if line.startswith(":"):
            continue
        if ":" in line:
            field, value = line.split(":", 1)
            if value.startswith(" "):
                value = value[1:]
        else:
            field, value = line, ""
        if field == "data":
            data_lines.append(value)
        elif field == "event":
            event_type = value

    return events


def _parse_rpc_payload(
    raw_text: str,
    *,
    expected_id: int | str | None = None,
    content_type: str | None = None,
) -> dict[str, Any]:
    """Parse JSON or WHATWG §9.2.6 SSE RPC body, skipping notifications and matching request id."""

    body = raw_text[1:] if raw_text.startswith("\ufeff") else raw_text
    if not body.strip():
        raise GhidraMCPClientError("ghidra-mcp 返回了空响应")

    is_sse = _is_sse_content_type(content_type) or (
        not _is_json_content_type(content_type) and _is_sse_stream(body)
    )
    if is_sse:
        null_id_error: dict[str, Any] | None = None
        for event_type, payload_text in _parse_sse_events(body):
            if event_type != "message" or not payload_text.strip():
                continue
            try:
                frame = json.loads(payload_text)
            except ValueError:
                continue
            if not isinstance(frame, dict) or _is_notification_frame(frame):
                continue
            if "result" not in frame and "error" not in frame:
                continue
            if expected_id is None or frame.get("id") == expected_id:
                return frame
            if "error" in frame and frame.get("id") is None:
                null_id_error = frame
        if null_id_error is not None:
            return null_id_error
        raise GhidraMCPClientError(
            f"ghidra-mcp SSE 流中未找到匹配的 JSON-RPC 响应帧（id={expected_id!r}）"
        )

    parsed = json.loads(body.strip())
    if not isinstance(parsed, dict):
        raise GhidraMCPClientError("ghidra-mcp 返回了非对象 JSON-RPC 响应")
    if "result" not in parsed and "error" not in parsed:
        raise GhidraMCPClientError("ghidra-mcp JSON-RPC 响应缺少 result/error 字段")
    if (
        expected_id is not None
        and parsed.get("id") != expected_id
        and not ("error" in parsed and parsed.get("id") is None)
    ):
        raise GhidraMCPClientError(
            f"ghidra-mcp JSON-RPC 响应 id 不匹配：期望 {expected_id!r}，收到 {parsed.get('id')!r}"
        )
    return parsed


def _extract_tool_result(rpc_response: dict[str, Any], tool_name: str) -> Any:
    if "error" in rpc_response:
        raise GhidraMCPClientError(f"{tool_name} RPC 错误：{rpc_response['error']}")
    result = rpc_response.get("result")
    if not isinstance(result, dict):
        raise GhidraMCPClientError(f"{tool_name} 返回了非预期的响应结构")
    if result.get("isError"):
        content = result.get("content") or []
        msg = (
            content[0].get("text", "") if content and isinstance(content[0], dict) else str(result)
        )
        if "未知程序" in msg or "unknown program" in msg.lower():
            msg = (
                f"{msg}（服务端可能已重启，可先调用 workspace(action='list', "
                "args={'include_restorable': True}) 查看并重开持久化项目）"
            )
        raise GhidraMCPClientError(f"{tool_name} 执行失败：{msg}")
    if "structuredContent" in result and result["structuredContent"] is not None:
        structured = result["structuredContent"]
        if isinstance(structured, dict) and set(structured.keys()) == {"result"}:
            return structured["result"]
        return structured
    content = result.get("content") or []
    if not content:
        return None
    if len(content) == 1 and isinstance(content[0], dict) and "text" in content[0]:
        text = content[0]["text"]
        try:
            return json.loads(text)
        except ValueError:
            return text
    parsed_items: list[Any] = []
    for item in content:
        if isinstance(item, dict) and "text" in item:
            try:
                parsed_items.append(json.loads(item["text"]))
            except ValueError:
                parsed_items.append(item["text"])
    return parsed_items


class GhidraMCPClient:
    """Streamable HTTP MCP client with singleflight session recovery and capability discovery."""

    def __init__(
        self,
        *,
        base_url: str,
        auth_token: str,
        timeout_seconds: float = 60.0,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.base_url = base_url
        self.auth_token = auth_token
        self.timeout_seconds = timeout_seconds
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(timeout=timeout_seconds)
        self._session_id: str | None = None
        self._session_lock = asyncio.Lock()
        self._tools_lock = asyncio.Lock()
        self._available_tools: frozenset[str] | None = None
        self._req_id = 0

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    def _next_id(self) -> int:
        self._req_id += 1
        return self._req_id

    def _headers(self, session_id: str | None = None) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self.auth_token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        return headers

    async def _ensure_session(
        self, *, stale_sid: str | None = None, force_new: bool = False
    ) -> str:
        async with self._session_lock:
            if not force_new:
                if stale_sid is None and self._session_id is not None:
                    return self._session_id
                if (
                    stale_sid is not None
                    and self._session_id is not None
                    and self._session_id != stale_sid
                ):
                    return self._session_id

            self._session_id = None
            self._available_tools = None
            init_id = self._next_id()
            payload = {
                "jsonrpc": "2.0",
                "id": init_id,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "ghidra-triage-mcp", "version": __version__},
                },
            }
            try:
                resp = await self._client.post(
                    self.base_url,
                    headers=self._headers(),
                    json=payload,
                    timeout=self.timeout_seconds,
                )
            except httpx.HTTPError as exc:
                raise GhidraMCPClientError(f"连接 ghidra-mcp 失败：{exc}") from exc
            if resp.status_code >= 400:
                raise GhidraMCPClientError(
                    f"ghidra-mcp initialize 失败（HTTP {resp.status_code}）：{resp.text[:300]}"
                )
            if resp.text.strip():
                init_rpc = _parse_rpc_payload(
                    resp.text,
                    expected_id=init_id,
                    content_type=resp.headers.get("content-type"),
                )
                if "error" in init_rpc:
                    raise GhidraMCPClientError(
                        f"ghidra-mcp initialize RPC 错误：{init_rpc['error']}"
                    )
            sid = resp.headers.get("Mcp-Session-Id") or resp.headers.get("mcp-session-id")
            if not sid:
                raise GhidraMCPClientError("ghidra-mcp initialize 响应缺少 Mcp-Session-Id")

            notif_payload = {
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
            }
            try:
                notif_resp = await self._client.post(
                    self.base_url,
                    headers=self._headers(sid),
                    json=notif_payload,
                    timeout=self.timeout_seconds,
                )
            except httpx.HTTPError as exc:
                raise GhidraMCPClientError(
                    f"ghidra-mcp notifications/initialized 网络失败：{exc}"
                ) from exc
            if notif_resp.status_code >= 400:
                raise GhidraMCPClientError(
                    f"ghidra-mcp notifications/initialized 失败（HTTP {notif_resp.status_code}）："
                    f"{notif_resp.text[:300]}"
                )

            self._session_id = sid
            return sid

    async def _send_rpc(self, method: str, params: dict[str, Any], *, label: str) -> dict[str, Any]:
        expired_sid: str | None = None
        for attempt in range(2):
            sid = await self._ensure_session(stale_sid=expired_sid if attempt > 0 else None)
            req_id = self._next_id()
            payload = {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": method,
                "params": params,
            }
            try:
                resp = await self._client.post(
                    self.base_url,
                    headers=self._headers(sid),
                    json=payload,
                    timeout=self.timeout_seconds,
                )
            except httpx.HTTPError as exc:
                raise GhidraMCPClientError(f"调用 {label} 网络失败：{exc}") from exc

            if resp.status_code in (400, 404) and attempt == 0:
                expired_sid = sid
                continue
            if resp.status_code >= 400:
                raise GhidraMCPClientError(
                    f"调用 {label} 失败（HTTP {resp.status_code}）：{resp.text[:300]}"
                )
            try:
                return _parse_rpc_payload(
                    resp.text,
                    expected_id=req_id,
                    content_type=resp.headers.get("content-type"),
                )
            except (GhidraMCPClientError, ValueError):
                if attempt == 0 and method != "tools/call":
                    expired_sid = sid
                    continue
                raise
        raise GhidraMCPClientError(f"调用 {label} 在重建会话后仍失败")

    async def list_tools(self) -> frozenset[str]:
        """Discover upstream exposed MCP tool names once per session."""

        if self._available_tools is not None:
            return self._available_tools
        async with self._tools_lock:
            if self._available_tools is not None:
                return self._available_tools
            try:
                rpc_resp = await self._send_rpc("tools/list", {}, label="tools/list")
            except (GhidraMCPClientError, ValueError):
                self._available_tools = DEFAULT_FACADE_TOOLS
                return self._available_tools
            result = rpc_resp.get("result")
            raw_tools = result.get("tools") if isinstance(result, dict) else None
            if not isinstance(raw_tools, list):
                self._available_tools = DEFAULT_FACADE_TOOLS
                return self._available_tools
            names = frozenset(
                str(entry["name"]).strip()
                for entry in raw_tools
                if isinstance(entry, dict) and str(entry.get("name") or "").strip()
            )
            self._available_tools = names or DEFAULT_FACADE_TOOLS
            return self._available_tools

    async def call_tool(self, name: str, arguments: dict[str, Any] | None = None) -> Any:
        """Invoke a tool on upstream ghidra-mcp with singleflight session recovery."""

        parsed = await self._send_rpc(
            "tools/call",
            {"name": name, "arguments": arguments or {}},
            label=name,
        )
        return _extract_tool_result(parsed, name)
