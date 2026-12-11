#!/usr/bin/env python3
"""PID-1 supervisor for an isolated unidbg worker container.

Responsibilities:
- Launch the worker JVM with strict heap/direct-memory bounds and optional AppCDS archive.
- Clean stale Unix Domain Socket files and /tmp artifacts on every exit/crash (including SIGSEGV 139).
- Automatically restart the worker JVM on non-SIGTERM exits (e.g., MAX_JOBS_PER_JVM recycle,
  watchdog Runtime.halt(70), OOM, or native backend SIGSEGV).
- Forward SIGTERM/SIGINT cleanly during container shutdown without restarting.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

WORKER_JAR = os.environ.get("UNIDBG_WORKER_JAR", "/opt/unidbg/unidbg-worker.jar")
APP_JSA = os.environ.get("UNIDBG_APP_JSA", "/opt/unidbg/app.jsa")
TMP_DIR = Path(os.environ.get("UNIDBG_TMP_DIR", "/tmp"))

_shutdown_requested = False
_child_proc: subprocess.Popen[bytes] | None = None


def resolve_socket_path() -> Path:
    explicit = os.environ.get("UNIDBG_SOCKET_PATH", "").strip()
    if explicit:
        return Path(explicit)
    hostname = os.environ.get("HOSTNAME", "").strip() or socket.gethostname() or "worker"
    sock_dir = os.environ.get("UNIDBG_SOCKET_DIR", "").strip()
    if sock_dir:
        return Path(sock_dir) / f"{hostname}.sock"
    return Path("/ipc") / f"{hostname}.sock"


def cleanup_artifacts(socket_path: Path) -> None:
    """Remove stale UDS socket file and wipe temporary files in /tmp."""
    try:
        if socket_path.exists() or socket_path.is_socket():
            socket_path.unlink(missing_ok=True)
    except OSError as exc:
        log(f"warn: failed to remove stale socket {socket_path}: {exc}")

    if TMP_DIR.is_dir():
        for entry in TMP_DIR.iterdir():
            try:
                if entry.is_dir() and not entry.is_symlink():
                    shutil.rmtree(entry, ignore_errors=True)
                else:
                    entry.unlink(missing_ok=True)
            except OSError:
                pass


def build_jvm_cmd() -> list[str]:
    cmd = [
        "java",
        "-Xms256m",
        "-Xmx768m",
        "-XX:MaxDirectMemorySize=256m",
        "-XX:+ExitOnOutOfMemoryError",
    ]
    if Path(APP_JSA).is_file():
        cmd.append(f"-XX:SharedArchiveFile={APP_JSA}")
    cmd.extend(["-jar", WORKER_JAR])
    return cmd


def log(message: str) -> None:
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    sys.stdout.write(f"[{ts}] [unidbg-supervisor] {message}\n")
    sys.stdout.flush()


def handle_termination(signum: int, _frame: object) -> None:
    global _shutdown_requested
    _shutdown_requested = True
    sig_name = signal.Signals(signum).name
    log(f"received {sig_name}; shutting down worker cleanly")
    proc = _child_proc
    if proc is not None and proc.poll() is None:
        try:
            proc.terminate()
        except OSError:
            pass


def write_exit_status(socket_path: Path, returncode: int, reason: str, elapsed: float) -> None:
    """Atomically record the worker JVM's last exit reason next to its UDS socket."""
    status_path = socket_path.with_suffix(".exit.json")
    tmp_path = socket_path.with_suffix(".exit.json.tmp")
    payload = {
        "returncode": returncode,
        "reason": reason,
        "crashed": reason in ("sigsegv", "sigkill-or-oom"),
        "elapsed_seconds": round(elapsed, 3),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    try:
        tmp_path.write_text(json.dumps(payload), encoding="utf-8")
        tmp_path.replace(status_path)
    except OSError as exc:
        log(f"warn: failed to write exit status {status_path}: {exc}")


def classify_exit(returncode: int) -> str:
    if returncode == 0:
        return "clean-recycle"
    if returncode == 70:
        return "watchdog-halt"
    if returncode in (139, -signal.SIGSEGV):
        return "sigsegv"
    if returncode in (137, -signal.SIGKILL):
        return "sigkill-or-oom"
    if returncode in (143, -signal.SIGTERM):
        return "sigterm"
    return f"exit-{returncode}"


def main() -> int:
    global _child_proc

    signal.signal(signal.SIGTERM, handle_termination)
    signal.signal(signal.SIGINT, handle_termination)

    socket_path = resolve_socket_path()
    socket_path.parent.mkdir(parents=True, exist_ok=True)

    child_env = os.environ.copy()
    child_env["UNIDBG_SOCKET_PATH"] = str(socket_path)

    consecutive_fast_crashes = 0

    log(f"starting supervisor (socket={socket_path}, jar={WORKER_JAR})")
    while not _shutdown_requested:
        cleanup_artifacts(socket_path)
        cmd = build_jvm_cmd()
        started_at = time.monotonic()
        log(f"launching worker JVM: {' '.join(cmd)}")

        _child_proc = subprocess.Popen(cmd, env=child_env)
        try:
            returncode = _child_proc.wait()
        except KeyboardInterrupt:
            handle_termination(signal.SIGINT, None)
            if _child_proc.poll() is None:
                try:
                    _child_proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    _child_proc.kill()
                    _child_proc.wait()
            returncode = _child_proc.returncode or 0
        finally:
            _child_proc = None

        elapsed = time.monotonic() - started_at
        reason = classify_exit(returncode)
        log(f"worker JVM exited: code={returncode} ({reason}) after {elapsed:.2f}s")
        write_exit_status(socket_path, returncode, reason, elapsed)
        cleanup_artifacts(socket_path)

        if _shutdown_requested or returncode in (143, -signal.SIGTERM):
            log("shutdown complete; exiting supervisor")
            return 0

        if returncode != 0 and elapsed < 2.0:
            consecutive_fast_crashes += 1
            backoff = min(2.0, 0.25 * (2 ** min(consecutive_fast_crashes - 1, 3)))
            log(f"rapid crash detected (#{consecutive_fast_crashes}); restarting in {backoff:.2f}s")
            time.sleep(backoff)
        else:
            consecutive_fast_crashes = 0
            time.sleep(0.1)

    cleanup_artifacts(socket_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
