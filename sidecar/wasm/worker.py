#!/usr/bin/env python3
"""Hardened UDS HTTP/1.1 worker server for the WASM analysis sidecar.

Listens on a Unix Domain Socket (``WASM_SOCKET_PATH``, default
``/ipc/worker-1.sock``) with zero external web framework dependencies.
Mirrors ``sidecar/symexec/worker.py`` with a 64 MiB body cap and hard fork
timeouts (default 15000 ms, max 60000 ms).
"""

from __future__ import annotations

import http.server
import json
import multiprocessing
import os
import signal
import socketserver
import sys
import threading
import time
from pathlib import Path
from typing import Any

try:
    from engine import (
        DEFAULT_TIMEOUT_MS,
        MAX_TIMEOUT_MS,
        MIN_TIMEOUT_MS,
        WasmInputError,
        dispatch_action,
        engine_health,
    )
except ImportError:  # pragma: no cover - package-relative import fallback
    from .engine import (
        DEFAULT_TIMEOUT_MS,
        MAX_TIMEOUT_MS,
        MIN_TIMEOUT_MS,
        WasmInputError,
        dispatch_action,
        engine_health,
    )

DEFAULT_SOCKET_PATH = "/ipc/worker-1.sock"
MAX_BODY_BYTES = 64 * 1024 * 1024  # 64 MiB


def _log(msg: str) -> None:
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    sys.stdout.write(f"[{ts}] [wasm-worker] {msg}\n")
    sys.stdout.flush()


def _error_response(status: str, error: str, **extra: Any) -> dict[str, Any]:
    resp: dict[str, Any] = {
        "ok": False,
        "status": status,
        "error": error,
    }
    resp.update(extra)
    return resp


def _run_action_in_child(action: str, payload: dict[str, Any], conn: Any) -> None:
    try:
        res = dispatch_action(action, payload)
        conn.send(("ok", res))
    except WasmInputError as exc:
        conn.send(("input_error", str(exc)))
    except Exception as exc:  # pragma: no cover - defensive guard
        conn.send(("internal_error", f"{type(exc).__name__}: {exc}"))
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _select_mp_context() -> Any:
    """Use fast `fork` on single-threaded Linux workers; `spawn` on macOS or multi-threaded hosts.

    Rust/wasmtime runtime state (e.g., Mach exception ports on macOS and Cranelift
    worker pools) cannot safely survive `os.fork()` in a multi-threaded process.
    """
    preferred = "spawn" if (sys.platform == "darwin" or threading.active_count() > 1) else "fork"
    try:
        return multiprocessing.get_context(preferred)
    except ValueError:
        return multiprocessing.get_context()


def _execute_with_hard_timeout(action: str, payload: dict[str, Any]) -> tuple[str, Any]:
    raw_timeout = payload.get("timeout_ms", DEFAULT_TIMEOUT_MS)
    try:
        timeout_ms = max(MIN_TIMEOUT_MS, min(int(raw_timeout), MAX_TIMEOUT_MS))
    except (TypeError, ValueError):
        timeout_ms = DEFAULT_TIMEOUT_MS
    wall_limit_s = (timeout_ms / 1000.0) + 1.5

    try:
        ctx = _select_mp_context()
    except ValueError:
        try:
            return "ok", dispatch_action(action, payload)
        except WasmInputError as exc:
            return "input_error", str(exc)
        except Exception as exc:
            return "internal_error", f"{type(exc).__name__}: {exc}"

    parent_conn, child_conn = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_run_action_in_child, args=(action, payload, child_conn), daemon=True)
    proc.start()
    child_conn.close()
    try:
        if parent_conn.poll(wall_limit_s):
            try:
                kind, data = parent_conn.recv()
            except (EOFError, OSError):
                proc.join(timeout=1.0)
                return "worker_crash", f"worker child exited unexpectedly (exitcode={proc.exitcode})"
            proc.join(timeout=1.0)
            return kind, data
        proc.kill()
        proc.join(timeout=1.0)
        return "timeout", timeout_ms
    finally:
        try:
            parent_conn.close()
        except Exception:
            pass
        if proc.is_alive():
            proc.kill()
            proc.join(timeout=0.5)


class WasmRequestHandler(http.server.BaseHTTPRequestHandler):
    """Minimal HTTP/1.1 handler over Unix Domain Socket."""

    protocol_version = "HTTP/1.1"
    server_version = "WasmWorker/1.0"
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
        self._send_json(404, _error_response("not_found", f"not found: {path}"))

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path != "/run":
            self._send_json(404, _error_response("not_found", f"not found: {path}"))
            return

        content_len_hdr = self.headers.get("Content-Length")
        if content_len_hdr is None:
            self._send_json(411, _error_response("invalid_request", "Content-Length header is required"))
            return
        try:
            content_len = int(content_len_hdr)
        except ValueError:
            self._send_json(400, _error_response("invalid_request", "invalid Content-Length header"))
            return
        if content_len < 0:
            self._send_json(400, _error_response("invalid_request", "negative Content-Length header"))
            return
        if content_len > MAX_BODY_BYTES:
            self._send_json(
                413,
                _error_response(
                    "payload_too_large",
                    f"payload exceeds maximum size of {MAX_BODY_BYTES} bytes",
                ),
            )
            return

        body_bytes = self.rfile.read(content_len)
        if len(body_bytes) != content_len:
            self._send_json(400, _error_response("invalid_request", "incomplete request body"))
            return

        try:
            body = json.loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(400, _error_response("invalid_request", f"invalid JSON payload: {exc}"))
            return

        if not isinstance(body, dict):
            self._send_json(400, _error_response("invalid_request", "JSON body must be an object"))
            return

        action = body.get("action")
        if not isinstance(action, str) or not action.strip():
            self._send_json(400, _error_response("invalid_request", "missing required 'action' field"))
            return

        # Support both nested {"action": ..., "payload": {...}} and flat {"action": ..., ...}.
        # Preserve list-typed "args" (used by WASM `call`), while also supporting dict-typed
        # nested "args" when "payload" is omitted for compatibility with symexec callers.
        nested_payload = body.get("payload")
        nested_args_dict = nested_payload is None and isinstance(body.get("args"), dict)

        skip_keys = {"action", "payload"}
        if nested_args_dict:
            skip_keys.add("args")

        merged_payload: dict[str, Any] = {
            k: v for k, v in body.items() if k not in skip_keys
        }
        if nested_payload is not None:
            if not isinstance(nested_payload, dict):
                self._send_json(400, _error_response("invalid_request", "'payload' must be a JSON object"))
                return
            merged_payload.update(nested_payload)
        elif nested_args_dict:
            merged_payload.update(body["args"])

        started = time.monotonic()
        kind, data = _execute_with_hard_timeout(action.strip(), merged_payload)
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        if kind == "input_error":
            self._send_json(400, _error_response("invalid_request", str(data), elapsed_ms=elapsed_ms))
            return
        if kind == "timeout":
            _log(f"hard-killed timed-out action={action!r} after {elapsed_ms}ms")
            self._send_json(
                200,
                _error_response(
                    "timeout",
                    f"wasm_timeout (exceeded {data}ms)",
                    elapsed_ms=elapsed_ms,
                ),
            )
            return
        if kind == "worker_crash":
            _log(f"worker child crashed executing action={action!r}: {data}")
            self._send_json(
                500,
                _error_response(
                    "worker_crash",
                    f"wasm worker child crashed: {data}",
                    worker_crashed=True,
                    sample_crash=True,
                    elapsed_ms=elapsed_ms,
                ),
            )
            return
        if kind != "ok":
            _log(f"error executing action={action!r}: {data}")
            self._send_json(
                500,
                _error_response("internal_error", f"internal wasm worker error: {data}", elapsed_ms=elapsed_ms),
            )
            return

        result = data
        if isinstance(result, dict) and "elapsed_ms" not in result:
            result["elapsed_ms"] = elapsed_ms
        self._send_json(200, result)


class WasmUnixServer(socketserver.UnixStreamServer):
    """Single-worker UnixStreamServer with clean socket permissions."""

    allow_reuse_address = True

    def server_bind(self) -> None:
        sock_path = Path(self.server_address)
        sock_path.parent.mkdir(parents=True, exist_ok=True)
        if sock_path.exists() or sock_path.is_socket():
            sock_path.unlink(missing_ok=True)
        super().server_bind()
        # Allow sibling sidecars / MCP server (UID 10001 / shared GID) to connect via shared UDS volume
        # without exposing world-writable (S_IWOTH) permissions rejected by _uds_pool.
        os.chmod(sock_path, 0o660)


def resolve_socket_path() -> Path:
    explicit = os.environ.get("WASM_SOCKET_PATH", "").strip()
    if explicit:
        return Path(explicit)
    return Path(DEFAULT_SOCKET_PATH)


def serve(socket_path: Path | None = None) -> int:
    sock_path = socket_path or resolve_socket_path()
    server = WasmUnixServer(str(sock_path), WasmRequestHandler)

    def _shutdown_handler(signum: int, _frame: object) -> None:
        sig_name = signal.Signals(signum).name
        _log(f"received {sig_name}; shutting down")
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _shutdown_handler)
    signal.signal(signal.SIGINT, _shutdown_handler)

    health = engine_health()
    _log(
        f"listening on uds://{sock_path} "
        f"(wasmtime={health['wasmtime_version']}, wabt={health['wabt_available']}, "
        f"binaryen={health['binaryen_available']}, files_root={health['files_root']})"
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
