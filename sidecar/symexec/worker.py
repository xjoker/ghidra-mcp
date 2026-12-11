#!/usr/bin/env python3
"""Hardened UDS HTTP/1.1 worker server for the SymExec sidecar.

Listens on a Unix Domain Socket (``SYMEXEC_SOCKET_PATH``, default
``/run/symexec/worker-1.sock``) with zero external web framework dependencies.
"""

from __future__ import annotations

import http.server
import json
import os
import signal
import socketserver
import sys
import threading
import time
from pathlib import Path
from typing import Any

from engine import SymExecInputError, dispatch_action, engine_health

DEFAULT_SOCKET_PATH = "/run/symexec/worker-1.sock"
MAX_BODY_BYTES = 4 * 1024 * 1024  # 4 MiB


def _log(msg: str) -> None:
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    sys.stdout.write(f"[{ts}] [symexec-worker] {msg}\n")
    sys.stdout.flush()


class SymExecRequestHandler(http.server.BaseHTTPRequestHandler):
    """Minimal HTTP/1.1 handler over Unix Domain Socket."""

    protocol_version = "HTTP/1.1"
    server_version = "SymExecWorker/1.0"
    sys_version = ""

    def address_string(self) -> str:
        return "uds"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Keep stdout clean; errors are explicitly logged via _log().
        return

    def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            self._send_json(200, engine_health())
            return
        self._send_json(404, {"ok": False, "error": f"not found: {path}"})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path != "/run":
            self._send_json(404, {"ok": False, "error": f"not found: {path}"})
            return

        content_len_hdr = self.headers.get("Content-Length")
        if content_len_hdr is None:
            self._send_json(411, {"ok": False, "error": "Content-Length header is required"})
            return
        try:
            content_len = int(content_len_hdr)
        except ValueError:
            self._send_json(400, {"ok": False, "error": "invalid Content-Length header"})
            return
        if content_len < 0:
            self._send_json(400, {"ok": False, "error": "negative Content-Length header"})
            return
        if content_len > MAX_BODY_BYTES:
            self._send_json(
                413,
                {"ok": False, "error": f"payload exceeds maximum size of {MAX_BODY_BYTES} bytes"},
            )
            return

        body_bytes = self.rfile.read(content_len)
        if len(body_bytes) != content_len:
            self._send_json(400, {"ok": False, "error": "incomplete request body"})
            return

        try:
            body = json.loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(400, {"ok": False, "error": f"invalid JSON payload: {exc}"})
            return

        if not isinstance(body, dict):
            self._send_json(400, {"ok": False, "error": "JSON body must be an object"})
            return

        action = body.get("action")
        if not isinstance(action, str) or not action.strip():
            self._send_json(400, {"ok": False, "error": "missing required 'action' field"})
            return

        # Support both nested {"action": ..., "payload": {...}} / "args": {...} and flat {"action": ..., ...}
        merged_payload: dict[str, Any] = {
            k: v for k, v in body.items() if k not in ("action", "payload", "args")
        }
        nested = body.get("payload")
        if nested is None:
            nested = body.get("args")
        if nested is not None:
            if not isinstance(nested, dict):
                self._send_json(400, {"ok": False, "error": "'payload' must be a JSON object"})
                return
            merged_payload.update(nested)

        started = time.monotonic()
        try:
            result = dispatch_action(action.strip(), merged_payload)
        except SymExecInputError as exc:
            self._send_json(400, {"ok": False, "error": str(exc)})
            return
        except Exception as exc:  # pragma: no cover - defensive guard
            _log(f"error executing action={action!r}: {type(exc).__name__}: {exc}")
            self._send_json(500, {"ok": False, "error": f"internal solver error: {type(exc).__name__}"})
            return

        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        if isinstance(result, dict) and "elapsed_ms" not in result:
            result["elapsed_ms"] = elapsed_ms
        self._send_json(200, result)


class SymExecUnixServer(socketserver.UnixStreamServer):
    """Single-worker UnixStreamServer with clean socket permissions."""

    allow_reuse_address = True

    def server_bind(self) -> None:
        sock_path = Path(self.server_address)
        sock_path.parent.mkdir(parents=True, exist_ok=True)
        if sock_path.exists() or sock_path.is_socket():
            sock_path.unlink(missing_ok=True)
        super().server_bind()
        # Allow ghidra-mcp (UID 10001) to connect to the shared UDS volume
        os.chmod(sock_path, 0o666)


def resolve_socket_path() -> Path:
    explicit = os.environ.get("SYMEXEC_SOCKET_PATH", "").strip()
    if explicit:
        return Path(explicit)
    return Path(DEFAULT_SOCKET_PATH)


def serve(socket_path: Path | None = None) -> int:
    sock_path = socket_path or resolve_socket_path()
    server = SymExecUnixServer(str(sock_path), SymExecRequestHandler)

    def _shutdown_handler(signum: int, _frame: object) -> None:
        sig_name = signal.Signals(signum).name
        _log(f"received {sig_name}; shutting down")
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown_handler)
    signal.signal(signal.SIGINT, _shutdown_handler)

    health = engine_health()
    _log(
        f"listening on uds://{sock_path} "
        f"(z3={health['z3_version']}, capstone={health['capstone_version']}, sympy={health['sympy_version']})"
    )
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()
        try:
            sock_path.unlink(missing_ok=True)
        except OSError:
            pass
        _log("stopped cleanly")
    return 0


if __name__ == "__main__":
    raise SystemExit(serve())
