"""文件传输 HTTP 路由；凭据是短期票据，不接受 MCP Bearer token。"""

from __future__ import annotations

from collections.abc import AsyncIterator
import errno
from hashlib import sha256
import logging
from urllib.parse import quote

from mcp.server.fastmcp import FastMCP
from starlette.requests import ClientDisconnect, Request
from starlette.responses import FileResponse, JSONResponse, Response

from .files import (
    FileConflictError,
    FileNotFoundInStoreError,
    FileTransfer,
    InvalidFileIdError,
    TicketError,
    UploadIntegrityError,
    UploadTooLargeError,
    parse_file_id,
)

_NO_STORE = {"Cache-Control": "no-store"}
_LOGGER = logging.getLogger(__name__)


def _error(
    status: int,
    code: str,
    *,
    headers: dict[str, str] | None = None,
    extra: dict[str, object] | None = None,
) -> JSONResponse:
    payload: dict[str, object] = {"error": code}
    if extra:
        payload.update(extra)
    return JSONResponse(payload, status_code=status, headers={**_NO_STORE, **(headers or {})})


def _bearer(request: Request) -> str:
    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return ""
    return token.strip()


_UNAUTHORIZED = {"WWW-Authenticate": "Bearer"}


def register_transfer_routes(app: FastMCP, transfer: FileTransfer) -> None:
    store, tickets = transfer.store, transfer.tickets

    @app.custom_route("/files/{file_id}", methods=["PUT"], include_in_schema=False)
    async def upload(request: Request) -> Response:
        try:
            file_id = parse_file_id(request.path_params["file_id"])
        except InvalidFileIdError:
            return _error(400, "invalid_file_id")
        try:
            ticket = tickets.resolve(_bearer(request), "upload", file_id)
        except TicketError:
            return _error(401, "invalid_ticket", headers=_UNAUTHORIZED)
        max_bytes = ticket.max_bytes if ticket.max_bytes is not None else transfer.max_upload_bytes
        declared = request.headers.get("content-length", "")
        if declared.isdecimal() and int(declared) > max_bytes:
            return _error(
                413,
                "too_large",
                extra={"detail": "exceeds_ticket_max_bytes", "max_bytes": max_bytes},
            )
        received_bytes = 0
        digest = sha256() if ticket.expected_sha256 is not None else None

        async def _tracked_stream() -> AsyncIterator[bytes]:
            nonlocal received_bytes
            async for chunk in request.stream():
                received_bytes += len(chunk)
                if digest is not None:
                    digest.update(chunk)
                yield chunk

        try:
            stored = await store.write_upload(
                file_id,
                _tracked_stream(),
                max_bytes=max_bytes,
                expected_sha256=ticket.expected_sha256,
                expected_size=ticket.expected_size,
                deadline=ticket.expires_at,
                clock=tickets.clock,
            )
        except UploadTooLargeError:
            return _error(
                413,
                "too_large",
                extra={"detail": "exceeds_ticket_max_bytes", "max_bytes": max_bytes},
            )
        except UploadIntegrityError as exc:
            detail_msg = str(exc).strip()
            low = detail_msg.lower()
            if ticket.expected_size is not None and received_bytes != ticket.expected_size:
                reason = "size_mismatch"
            elif "sha256" in low or ticket.expected_sha256 is not None:
                reason = "sha256_mismatch"
            elif "size" in low or "大小" in detail_msg:
                reason = "size_mismatch"
            else:
                reason = "integrity_mismatch"
            extra: dict[str, object] = {
                "reason": reason,
                **({"detail": detail_msg} if detail_msg else {}),
                "received_size": received_bytes,
                **({"expected_size": ticket.expected_size} if ticket.expected_size is not None else {}),
            }
            if reason == "sha256_mismatch":
                if ticket.expected_sha256 is not None:
                    extra["expected_sha256"] = ticket.expected_sha256
                if digest is not None:
                    extra["received_sha256"] = digest.hexdigest()
            _LOGGER.warning(
                "Upload integrity mismatch (file_id=%s, reason=%s, received_size=%s, expected_size=%s)",
                file_id,
                reason,
                received_bytes,
                ticket.expected_size,
            )
            return _error(400, "integrity_mismatch", extra=extra)
        except FileConflictError:
            return _error(409, "already_uploaded")
        except FileNotFoundInStoreError:
            return _error(404, "not_found")
        except TicketError:
            return _error(401, "invalid_ticket", headers=_UNAUTHORIZED)
        except ClientDisconnect:
            _LOGGER.warning("Upload aborted by client (file_id=%s)", file_id)
            return Response(status_code=499, headers=_NO_STORE)
        except OSError as exc:
            if exc.errno == errno.ENOSPC:
                _LOGGER.warning("Upload failed due to insufficient storage (file_id=%s)", file_id)
                return _error(507, "insufficient_storage")
            raise
        return JSONResponse(stored.to_json(), status_code=201, headers=_NO_STORE)

    @app.custom_route("/files/{file_id}", methods=["GET"], include_in_schema=False)
    async def download(request: Request) -> Response:
        try:
            file_id = parse_file_id(request.path_params["file_id"])
        except InvalidFileIdError:
            return _error(400, "invalid_file_id")
        try:
            tickets.resolve(_bearer(request), "download", file_id)
        except TicketError:
            return _error(401, "invalid_ticket", headers=_UNAUTHORIZED)
        try:
            stored = store.get(file_id)
        except FileNotFoundInStoreError:
            return _error(404, "not_found")
        return FileResponse(
            store.blob_path(file_id),
            media_type="application/octet-stream",
            headers={
                **_NO_STORE,
                "Content-Disposition": (
                    f"attachment; filename*=UTF-8''{quote(stored.name, safe='')}"
                ),
                "X-Content-SHA256": stored.sha256,
            },
        )
