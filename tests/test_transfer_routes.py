"""HTTP transfer route tests, including mid-stream ClientDisconnect handling."""

from __future__ import annotations

import logging
from pathlib import Path

import anyio
import pytest
from mcp.server.fastmcp import FastMCP

from ghidra_mcp.files import FileStore, FileTransfer, TransferTickets
from ghidra_mcp.transfer_routes import register_transfer_routes


def _make_transfer_app(tmp_path: Path) -> tuple[FastMCP, FileTransfer]:
    transfer = FileTransfer(
        FileStore(tmp_path / "files"),
        TransferTickets(ttl_seconds=600),
        public_url="http://127.0.0.1:8765",
        max_upload_bytes=1024,
    )
    app = FastMCP("test-transfer", stateless_http=True, json_response=True)
    register_transfer_routes(app, transfer)
    return app, transfer


def test_upload_client_disconnect_returns_499_logs_single_warning_and_cleans_partial(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    app, transfer = _make_transfer_app(tmp_path)
    asgi_app = app.streamable_http_app()
    file_id = transfer.store.reserve_upload("aborted.bin")
    token, _ticket = transfer.tickets.issue("upload", file_id, max_bytes=1024)

    events = [
        {"type": "http.request", "body": b"partial-bytes", "more_body": True},
        {"type": "http.disconnect"},
    ]
    sent: list[dict[str, object]] = []

    async def receive() -> dict[str, object]:
        return events.pop(0) if events else {"type": "http.disconnect"}

    async def send(message: dict[str, object]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "PUT",
        "scheme": "http",
        "path": f"/files/{file_id}",
        "raw_path": f"/files/{file_id}".encode("ascii"),
        "query_string": b"",
        "headers": [
            (b"authorization", f"Bearer {token}".encode("ascii")),
            (b"content-length", b"100"),
        ],
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8765),
    }

    with caplog.at_level(logging.WARNING, logger="ghidra_mcp.transfer_routes"):
        anyio.run(asgi_app, scope, receive, send)

    start_msg = next(m for m in sent if m["type"] == "http.response.start")
    assert start_msg["status"] == 499

    warnings = [r for r in caplog.records if r.name == "ghidra_mcp.transfer_routes"]
    assert len(warnings) == 1
    assert warnings[0].levelno == logging.WARNING
    assert warnings[0].exc_info is None
    assert str(file_id) in warnings[0].getMessage()

    assert not (tmp_path / "files" / file_id / "blob.partial").exists()
    assert file_id not in transfer.store._inflight

    # Slot remains clean so a retry upload succeeds.
    retry_events = [
        {"type": "http.request", "body": b"complete-payload", "more_body": False},
    ]
    retry_sent: list[dict[str, object]] = []

    async def retry_receive() -> dict[str, object]:
        return retry_events.pop(0) if retry_events else {"type": "http.disconnect"}

    async def retry_send(message: dict[str, object]) -> None:
        retry_sent.append(message)

    retry_scope = {
        **scope,
        "headers": [
            (b"authorization", f"Bearer {token}".encode("ascii")),
            (b"content-length", b"16"),
        ],
    }
    anyio.run(asgi_app, retry_scope, retry_receive, retry_send)
    retry_start = next(m for m in retry_sent if m["type"] == "http.response.start")
    assert retry_start["status"] == 201
    assert transfer.store.get(file_id).size_bytes == 16
