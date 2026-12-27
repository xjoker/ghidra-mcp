"""Isolated killable subprocess worker and framed IPC protocol for ``ghidra_exec``.

This module is intentionally stdlib-only at import time so spawned worker
processes start in ~30ms without importing OpenTelemetry, Prometheus, or
server-side telemetry stacks.
"""

from __future__ import annotations

import ast
import atexit
import base64
import binascii
import collections
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
import contextvars
import ctypes
import gc
import inspect
import json
import os
from pathlib import Path
import re
import resource
import selectors
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import TYPE_CHECKING, Any
import zlib

if TYPE_CHECKING:
    from .code_sandbox import SandboxLimits

_MAX_FRAME_BYTES = 32 * 1024 * 1024
_HEADER_STRUCT = struct.Struct("!I")
_WORKER_SPAWN_TIMEOUT = 5.0
_WATCHDOG_TICK_SECONDS = 0.025
_MAX_IDLE_WORKERS = 2
_MAX_EXECS_PER_WORKER = 64
_RECYCLE_RSS_BYTES = 192 * 1024 * 1024
_GC_TRIGGER_CHARGED_BYTES = 16 * 1024 * 1024

_ENV_WHITELIST_EXACT = frozenset({
    "PATH",
    "PYTHONPATH",
    "VIRTUAL_ENV",
    "HOME",
    "TMPDIR",
    "LANG",
    "SYSTEMROOT",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONNOUSERSITE",
    "PYTHONUTF8",
    "PYTHONIOENCODING",
})

_TAG_KEYS = frozenset({"__b__", "__ba__", "__t__", "__s__", "__fs__", "__d__", "__opaque__"})

# Cached libproc handle on macOS for fast live RSS probing of any PID.
_LIBPROC_LOCK = threading.Lock()
_LIBPROC: Any = None
_LIBPROC_LOADED = False
_PROC_PIDTASKINFO = 4
_PROC_TASKINFO_SIZE = 96


def _get_libproc() -> Any:
    global _LIBPROC, _LIBPROC_LOADED
    if _LIBPROC_LOADED:
        return _LIBPROC
    with _LIBPROC_LOCK:
        if not _LIBPROC_LOADED:
            try:
                _LIBPROC = ctypes.CDLL("/usr/lib/libproc.dylib")
            except OSError:
                _LIBPROC = None
            _LIBPROC_LOADED = True
    return _LIBPROC


def get_process_rss_bytes(pid: int | None = None) -> int:
    """Return current live resident set size (bytes) for ``pid`` (default: self)."""
    target_pid = os.getpid() if pid is None else int(pid)
    if sys.platform.startswith("linux"):
        try:
            parts = Path(f"/proc/{target_pid}/statm").read_text(encoding="utf-8").split()
            if len(parts) >= 2:
                return int(parts[1]) * os.sysconf("SC_PAGE_SIZE")
        except Exception:
            pass
    elif sys.platform == "darwin":
        lp = _get_libproc()
        if lp is not None:
            try:
                buf = ctypes.create_string_buffer(_PROC_TASKINFO_SIZE)
                ret = lp.proc_pidinfo(target_pid, _PROC_PIDTASKINFO, 0, buf, _PROC_TASKINFO_SIZE)
                if ret >= 16:
                    # struct proc_taskinfo: uint64_t pti_virtual_size (0), uint64_t pti_resident_size (8)
                    return int(struct.unpack_from("<Q", buf, 8)[0])
            except Exception:
                pass
    if pid is None or target_pid == os.getpid():
        try:
            rss = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
            return rss if sys.platform == "darwin" else rss * 1024
        except Exception:
            return 0
    return 0


def _get_self_vsize_bytes() -> int:
    if sys.platform.startswith("linux"):
        try:
            parts = Path("/proc/self/statm").read_text(encoding="utf-8").split()
            if parts:
                return int(parts[0]) * os.sysconf("SC_PAGE_SIZE")
        except Exception:
            pass
    return 0


def _apply_child_rlimit_as(max_memory_bytes: int) -> None:
    """Apply Linux RLIMIT_AS headroom cap in the child worker (best-effort)."""
    if not sys.platform.startswith("linux"):
        return
    try:
        soft_cur, hard_cur = resource.getrlimit(resource.RLIMIT_AS)
        baseline_vsize = _get_self_vsize_bytes()
        target = max(baseline_vsize + int(max_memory_bytes) + 256 * 1024 * 1024, 512 * 1024 * 1024)
        if hard_cur != resource.RLIM_INFINITY and target > hard_cur:
            target = hard_cur
        if soft_cur == resource.RLIM_INFINITY or target < soft_cur:
            resource.setrlimit(resource.RLIMIT_AS, (target, hard_cur))
    except (ValueError, OSError, AttributeError):
        pass


def _sanitized_worker_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        if k in _ENV_WHITELIST_EXACT or k.startswith("LC_"):
            env[k] = v
    # Ensure the checkout's src directory is on PYTHONPATH so `-m ghidra_mcp.sandbox_worker`
    # always resolves the exact package tree even in isolated worktrees.
    src_root = str(Path(__file__).resolve().parents[1])
    existing_pp = env.get("PYTHONPATH", "")
    parts = [p for p in existing_pp.split(os.pathsep) if p] if existing_pp else []
    if src_root not in parts:
        parts.insert(0, src_root)
    env["PYTHONPATH"] = os.pathsep.join(parts)
    return env


def _kill_and_reap_process(proc: subprocess.Popen[Any], sock: socket.socket | None = None) -> None:
    """Unconditionally SIGKILL the worker's process group and reap it (zero zombies)."""
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass
    if proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            pass
        try:
            proc.kill()
        except (ProcessLookupError, OSError):
            pass
    try:
        proc.wait(timeout=5.0)
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except (ProcessLookupError, OSError):
            pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            pass


# ---------------------------------------------------------------------------
# Framed JSON IPC codec (never pickle)
# ---------------------------------------------------------------------------


def send_frame(sock: socket.socket, payload: Mapping[str, Any]) -> None:
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw) > _MAX_FRAME_BYTES:
        raise ValueError(f"IPC frame size {len(raw)} exceeds maximum ({_MAX_FRAME_BYTES})")
    buf = memoryview(_HEADER_STRUCT.pack(len(raw)) + raw)
    sent = 0
    total = len(buf)
    while sent < total:
        try:
            n = sock.send(buf[sent:])
            if n <= 0:
                raise BrokenPipeError("IPC socket closed during send")
            sent += n
        except BlockingIOError:
            sel = selectors.DefaultSelector()
            try:
                sel.register(sock, selectors.EVENT_WRITE)
                if not sel.select(timeout=1.0):
                    raise TimeoutError("Timed out writing IPC frame") from None
            finally:
                sel.close()


def _recv_exact(sock: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None if not buf else (_raise_eof())
        buf.extend(chunk)
    return bytes(buf)


def _raise_eof() -> bytes:
    raise EOFError("Truncated IPC frame")


def recv_frame(sock: socket.socket) -> dict[str, Any] | None:
    hdr = _recv_exact(sock, 4)
    if hdr is None:
        return None
    (length,) = _HEADER_STRUCT.unpack(hdr)
    if length == 0 or length > _MAX_FRAME_BYTES:
        raise ValueError(f"Invalid IPC frame length: {length}")
    body = _recv_exact(sock, length)
    if body is None:
        raise EOFError("Truncated IPC frame body")
    obj = json.loads(body.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("IPC frame payload must be a JSON object")
    return obj


class _NonBlockingFrameReader:
    """Incremental frame reader for parent's ``selectors`` loop."""

    __slots__ = ("_buf", "_eof")

    def __init__(self) -> None:
        self._buf = bytearray()
        self._eof = False

    @property
    def eof(self) -> bool:
        return self._eof

    def read_available(self, sock: socket.socket) -> list[dict[str, Any]]:
        frames: list[dict[str, Any]] = []
        while True:
            try:
                chunk = sock.recv(65536)
            except BlockingIOError:
                break
            except OSError:
                self._eof = True
                break
            if not chunk:
                self._eof = True
                break
            self._buf.extend(chunk)
            if len(self._buf) > _MAX_FRAME_BYTES + 4:
                raise ValueError("IPC frame buffer exceeded maximum allowed size")
        while len(self._buf) >= 4:
            (length,) = _HEADER_STRUCT.unpack_from(self._buf, 0)
            if length == 0 or length > _MAX_FRAME_BYTES:
                raise ValueError(f"Invalid IPC frame length: {length}")
            if len(self._buf) < 4 + length:
                break
            raw = bytes(self._buf[4 : 4 + length])
            del self._buf[: 4 + length]
            obj = json.loads(raw.decode("utf-8"))
            if not isinstance(obj, dict):
                raise ValueError("IPC frame payload must be a JSON object")
            frames.append(obj)
        return frames


class _OpaqueParentObject:
    """Non-callable, attribute-locked proxy for non-JSON-serializable parent return objects."""

    __slots__ = ("_type_name", "_repr_text")

    def __init__(self, type_name: str, repr_text: str) -> None:
        self._type_name = type_name
        self._repr_text = repr_text

    def __repr__(self) -> str:
        return self._repr_text


def encode_ipc_value(value: Any, *, _seen: set[int] | None = None, _depth: int = 0) -> Any:
    if _depth > 64:
        return "<max depth exceeded>"
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, bytes):
        return {"__b__": base64.b64encode(value).decode("ascii")}
    if isinstance(value, bytearray):
        return {"__ba__": base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, memoryview):
        return {"__b__": base64.b64encode(bytes(value)).decode("ascii")}
    if isinstance(value, _OpaqueParentObject):
        return {"__opaque__": value._type_name, "r": value._repr_text}
    # Handle _SafeMatch without importing code_sandbox at module load time.
    if type(value).__name__ == "_SafeMatch" and hasattr(value, "_to_dict"):
        return value._to_dict()
    if isinstance(value, (list, tuple, set, frozenset, Mapping, collections.deque)):
        seen = set() if _seen is None else _seen
        oid = id(value)
        if oid in seen:
            return "<circular reference>"
        seen.add(oid)
        try:
            if isinstance(value, list):
                return [encode_ipc_value(x, _seen=seen, _depth=_depth + 1) for x in value]
            if isinstance(value, tuple):
                return {"__t__": [encode_ipc_value(x, _seen=seen, _depth=_depth + 1) for x in value]}
            if isinstance(value, set):
                return {"__s__": [encode_ipc_value(x, _seen=seen, _depth=_depth + 1) for x in value]}
            if isinstance(value, frozenset):
                return {"__fs__": [encode_ipc_value(x, _seen=seen, _depth=_depth + 1) for x in value]}
            if isinstance(value, collections.deque):
                return [encode_ipc_value(x, _seen=seen, _depth=_depth + 1) for x in value]
            # Mapping
            plain_keys = all(isinstance(k, str) for k in value)
            if plain_keys:
                if (len(value) == 1 and next(iter(value)) in _TAG_KEYS) or (
                    len(value) == 2 and "__opaque__" in value and "r" in value
                ):
                    return {
                        "__d__": [
                            [encode_ipc_value(k, _seen=seen, _depth=_depth + 1), encode_ipc_value(v, _seen=seen, _depth=_depth + 1)]
                            for k, v in value.items()
                        ]
                    }
                return {k: encode_ipc_value(v, _seen=seen, _depth=_depth + 1) for k, v in value.items()}
            return {
                "__d__": [
                    [encode_ipc_value(k, _seen=seen, _depth=_depth + 1), encode_ipc_value(v, _seen=seen, _depth=_depth + 1)]
                    for k, v in value.items()
                ]
            }
        finally:
            seen.discard(oid)
    try:
        r = repr(value)[:200]
    except Exception:
        r = f"<{type(value).__name__}>"
    return {"__opaque__": type(value).__name__, "r": r}


def decode_ipc_value(value: Any, *, _depth: int = 0) -> Any:
    if _depth > 64:
        return value
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, list):
        return [decode_ipc_value(x, _depth=_depth + 1) for x in value]
    if isinstance(value, dict):
        if len(value) == 1:
            if "__b__" in value:
                return base64.b64decode(value["__b__"])
            if "__ba__" in value:
                return bytearray(base64.b64decode(value["__ba__"]))
            if "__t__" in value:
                return tuple(decode_ipc_value(x, _depth=_depth + 1) for x in value["__t__"])
            if "__s__" in value:
                return {decode_ipc_value(x, _depth=_depth + 1) for x in value["__s__"]}
            if "__fs__" in value:
                return frozenset(decode_ipc_value(x, _depth=_depth + 1) for x in value["__fs__"])
            if "__d__" in value:
                return {
                    decode_ipc_value(k, _depth=_depth + 1): decode_ipc_value(v, _depth=_depth + 1)
                    for k, v in value["__d__"]
                }
        if len(value) == 2 and "__opaque__" in value and "r" in value:
            return _OpaqueParentObject(str(value["__opaque__"]), str(value["r"]))
        return {k: decode_ipc_value(v, _depth=_depth + 1) for k, v in value.items()}
    return value


# ---------------------------------------------------------------------------
# Exception serialization & faithful reconstruction
# ---------------------------------------------------------------------------

_BUILTIN_EXC_MAP: dict[str, type[Exception]] = {
    cls.__name__: cls
    for cls in (
        Exception,
        ValueError,
        KeyError,
        TypeError,
        NameError,
        UnboundLocalError,
        IndexError,
        RuntimeError,
        ZeroDivisionError,
        AttributeError,
        OverflowError,
        LookupError,
        ArithmeticError,
        UnicodeError,
        UnicodeDecodeError,
        UnicodeEncodeError,
        ImportError,
        StopIteration,
    )
}
_STDLIB_EXC_MAP: dict[str, type[Exception]] = {
    "struct.error": struct.error,
    "zlib.error": zlib.error,
    "binascii.Error": binascii.Error,
    "re.error": re.error,
    "json.JSONDecodeError": json.JSONDecodeError,
}


def _reconstruct_tool_input_error(reason: str) -> Exception:
    from .tools._address import ToolInputError

    return ToolInputError(f"{reason}")


def _serialize_exception(exc: BaseException, *, err_id: int | None = None) -> dict[str, Any]:
    from .code_sandbox import SandboxError, SandboxSecurityError, SandboxTimeoutError

    payload: dict[str, Any] = {
        "exc_type": type(exc).__name__,
        "msg": str(exc),
    }
    if err_id is not None:
        payload["err_id"] = err_id
    if (rpc_err_id := getattr(exc, "_sandbox_rpc_err_id", None)) is not None:
        payload["rpc_err_id"] = rpc_err_id

    if isinstance(exc, SandboxTimeoutError):
        payload["exc_type"] = "SandboxTimeoutError"
        payload["timeout_detail"] = {
            "committed_operations": list(exc.committed_operations),
            "partial_side_effects": bool(exc.partial_side_effects),
            "retry_safe": bool(exc.retry_safe),
            "active_workers": int(exc.active_workers),
        }
    elif isinstance(exc, SandboxSecurityError):
        payload["exc_type"] = "SandboxSecurityError"
    elif isinstance(exc, SandboxError):
        payload["exc_type"] = "SandboxError"
    elif isinstance(exc, json.JSONDecodeError):
        payload["exc_type"] = "json.JSONDecodeError"
        payload["json_err"] = {
            "msg": exc.msg,
            "doc": exc.doc[:4096] if isinstance(exc.doc, str) else "",
            "pos": int(exc.pos),
            "args0": exc.args[0] if exc.args else str(exc),
        }
    elif isinstance(exc, struct.error):
        payload["exc_type"] = "struct.error"
    elif isinstance(exc, zlib.error):
        payload["exc_type"] = "zlib.error"
    elif isinstance(exc, binascii.Error):
        payload["exc_type"] = "binascii.Error"
    elif isinstance(exc, re.error):
        payload["exc_type"] = "re.error"
    elif isinstance(exc, KeyError):
        payload["exc_type"] = "KeyError"
        if exc.args:
            payload["key_arg0"] = encode_ipc_value(exc.args[0])
    elif isinstance(exc, ValueError) and type(exc).__name__ == "ToolInputError":
        payload["exc_type"] = "ToolInputError"
    elif isinstance(exc, RuntimeError) and type(exc).__name__ == "WorkspaceError":
        payload["exc_type"] = "WorkspaceError"
    else:
        # Provide fallback base class so `except ValueError:` / `except RuntimeError:` matches in child.
        for base_name in ("ValueError", "TypeError", "KeyError", "IndexError", "AttributeError", "RuntimeError"):
            base_cls = _BUILTIN_EXC_MAP[base_name]
            if isinstance(exc, base_cls):
                payload["base_type"] = base_name
                break
    return payload


def _deserialize_exception(data: Mapping[str, Any], *, in_parent: bool) -> BaseException:
    from .code_sandbox import SandboxError, SandboxSecurityError, SandboxTimeoutError

    exc_type = str(data.get("exc_type") or "RuntimeError")
    msg = str(data.get("msg") or "")
    exc: BaseException

    if exc_type == "SandboxTimeoutError":
        td = data.get("timeout_detail") or {}
        exc = SandboxTimeoutError(
            msg,
            committed_operations=list(td.get("committed_operations") or []),
            partial_side_effects=bool(td.get("partial_side_effects", False)),
            retry_safe=bool(td.get("retry_safe", True)),
            active_workers=int(td.get("active_workers", 0)),
        )
    elif exc_type == "SandboxSecurityError":
        exc = SandboxSecurityError(msg)
    elif exc_type == "SandboxError":
        exc = SandboxError(msg)
    elif exc_type == "ToolInputError":
        exc = _reconstruct_tool_input_error(msg) if in_parent else ValueError(msg)
    elif exc_type == "WorkspaceError":
        exc = RuntimeError(msg)
    elif exc_type == "json.JSONDecodeError":
        je = data.get("json_err") or {}
        exc = json.JSONDecodeError(str(je.get("msg", msg)), str(je.get("doc", "")), int(je.get("pos", 0)))
        if "args0" in je and je["args0"] != (exc.args[0] if exc.args else None):
            exc.args = (str(je["args0"]),)
    elif exc_type == "KeyError":
        if "key_arg0" in data:
            exc = KeyError(decode_ipc_value(data["key_arg0"]))
        else:
            exc = KeyError(msg)
    elif exc_type in _STDLIB_EXC_MAP:
        exc = _STDLIB_EXC_MAP[exc_type](msg)
    elif exc_type in _BUILTIN_EXC_MAP:
        cls = _BUILTIN_EXC_MAP[exc_type]
        if cls in (UnicodeDecodeError, UnicodeEncodeError):
            exc = UnicodeError(msg)
        else:
            exc = cls(msg)
    else:
        base_name = str(data.get("base_type") or "RuntimeError")
        exc = _BUILTIN_EXC_MAP.get(base_name, RuntimeError)(msg)

    if (err_id := data.get("err_id")) is not None:
        try:
            setattr(exc, "_sandbox_rpc_err_id", int(err_id))
        except (AttributeError, TypeError):
            pass
    elif (rpc_err_id := data.get("rpc_err_id")) is not None:
        try:
            setattr(exc, "_sandbox_rpc_err_id", int(rpc_err_id))
        except (AttributeError, TypeError):
            pass
    return exc


# ---------------------------------------------------------------------------
# Signature serialization for _ChildRpcProxy
# ---------------------------------------------------------------------------


def _serialize_api_schema(api: Mapping[str, Callable[..., Any]] | None) -> dict[str, dict[str, Any]]:
    schema: dict[str, dict[str, Any]] = {}
    if not api:
        return schema
    for name, fn in api.items():
        if name.startswith("_"):
            continue
        params: list[list[Any]] | None = None
        try:
            sig = inspect.signature(fn)
            params = [
                [p.name, int(p.kind), p.default is not inspect.Parameter.empty]
                for p in sig.parameters.values()
            ]
        except (TypeError, ValueError):
            params = None
        raw_doc = getattr(fn, "__doc__", None)
        doc = raw_doc if isinstance(raw_doc, str) and raw_doc.strip() else None
        schema[name] = {"params": params, "doc": doc}
    return schema


def _build_signature_from_schema(params: list[list[Any]] | None) -> inspect.Signature | None:
    if params is None:
        return None
    sig_params: list[inspect.Parameter] = []
    for item in params:
        p_name, p_kind, has_default = str(item[0]), inspect._ParameterKind(int(item[1])), bool(item[2])
        default = None if has_default else inspect.Parameter.empty
        sig_params.append(inspect.Parameter(p_name, p_kind, default=default))
    return inspect.Signature(sig_params)


# ---------------------------------------------------------------------------
# Child-side RPC client & proxy
# ---------------------------------------------------------------------------


class _ChildRpcClient:
    """Multiplexed RPC client running inside the sandbox worker process."""

    def __init__(self, sock: socket.socket) -> None:
        self._sock = sock
        self._send_lock = threading.Lock()
        self._pending_lock = threading.Lock()
        self._pending: dict[int, tuple[threading.Event, list[dict[str, Any]]]] = {}
        self._next_id = 0
        self._closed = False
        self._reader_thread: threading.Thread | None = None
        self._evaluator_ref: Any = None

    def start_reader(self) -> None:
        self._closed = False
        t = threading.Thread(target=self._reader_loop, name="sandbox-worker-rpc-reader", daemon=True)
        self._reader_thread = t
        t.start()

    def stop_reader(self) -> None:
        self._closed = True
        with self._pending_lock:
            for ev, _ in self._pending.values():
                ev.set()

    def _reader_loop(self) -> None:
        while not self._closed:
            try:
                msg = recv_frame(self._sock)
            except Exception:
                self._closed = True
                break
            if msg is None:
                self._closed = True
                break
            mtype = msg.get("t")
            if mtype in ("call_ok", "call_err"):
                req_id = msg.get("id")
                with self._pending_lock:
                    slot = self._pending.pop(int(req_id), None) if req_id is not None else None
                if slot is not None:
                    ev, box = slot
                    box.append(msg)
                    ev.set()
            elif mtype == "cancel_exec":
                ev_obj = self._evaluator_ref
                if ev_obj is not None:
                    ev_obj._cancel_event.set()
            elif mtype == "exec_end_ack":
                break
        with self._pending_lock:
            for ev, _ in self._pending.values():
                ev.set()

    def send(self, payload: Mapping[str, Any]) -> None:
        with self._send_lock:
            send_frame(self._sock, payload)

    def send_cancel_batch(self, batch_id: int) -> None:
        try:
            self.send({"t": "cancel_batch", "batch": int(batch_id)})
        except OSError:
            pass

    def send_audit_step(self, payload: Mapping[str, Any]) -> None:
        try:
            self.send({"t": "audit_step", **payload})
        except OSError:
            pass

    def call_parent(
        self,
        ns: str,
        fn: str,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        *,
        batch_id: int | None,
        step_index: int,
        suppress_audit: bool = False,
    ) -> Any:
        from .code_sandbox import SandboxError

        if self._closed:
            raise SandboxError("Sandbox worker IPC channel closed")
        ev = threading.Event()
        box: list[dict[str, Any]] = []
        with self._pending_lock:
            self._next_id += 1
            req_id = self._next_id
            self._pending[req_id] = (ev, box)
        try:
            self.send({
                "t": "call",
                "id": req_id,
                "ns": ns,
                "fn": fn,
                "args": encode_ipc_value(list(args)),
                "kw": encode_ipc_value(kwargs),
                "batch": batch_id,
                "step": int(step_index),
                "suppress_audit": bool(suppress_audit),
            })
        except Exception:
            with self._pending_lock:
                self._pending.pop(req_id, None)
            raise
        while not ev.wait(timeout=0.05):
            if self._closed:
                with self._pending_lock:
                    self._pending.pop(req_id, None)
                raise SandboxError("Sandbox worker IPC channel closed during RPC")
            evaluator = self._evaluator_ref
            if evaluator is not None:
                evaluator.check_cancelled()
                evaluator.check_timeout()
        if not box:
            raise SandboxError("Sandbox worker IPC channel closed before RPC reply")
        reply = box[0]
        if reply.get("t") == "call_ok":
            return decode_ipc_value(reply.get("val"))
        raise _deserialize_exception(reply, in_parent=False)


class _ChildRpcProxy:
    """Callable proxy in the child worker forwarding calls to parent ``ghidra_api``."""

    def __init__(
        self,
        ns: str,
        name: str,
        client: _ChildRpcClient,
        *,
        signature: inspect.Signature | None,
        doc: str | None,
    ) -> None:
        self._ns = ns
        self._name = name
        self._client = client
        if signature is not None:
            self.__signature__ = signature
        if doc is not None:
            self.__doc__ = doc

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        # Strip script-supplied deadline/cancel_event; parent injects the real ones.
        if "deadline" in kwargs or "cancel_event" in kwargs:
            kwargs = {k: v for k, v in kwargs.items() if k not in ("deadline", "cancel_event")}
        evaluator = self._client._evaluator_ref
        batch_id: int | None = None
        step_index = 0
        suppress_audit = False
        if evaluator is not None:
            step_index = evaluator.steps
            batches = getattr(evaluator._thread_local, "parallel_batch_ids", None)
            if batches:
                batch_id = batches[-1]
            suppress_audit = bool(getattr(evaluator._thread_local, "suppress_rpc_audit", False))
        return self._client.call_parent(
            self._ns,
            self._name,
            args,
            kwargs,
            batch_id=batch_id,
            step_index=step_index,
            suppress_audit=suppress_audit,
        )


# ---------------------------------------------------------------------------
# Child worker main loop
# ---------------------------------------------------------------------------


def _run_child_exec(sock: socket.socket, msg: Mapping[str, Any], baseline_rss: int) -> bool:
    """Execute one script in the child worker. Returns True if worker stays clean for reuse."""
    from .code_sandbox import (
        SandboxError,
        SandboxLimits,
        SandboxTimeoutError,
        _SANDBOX_CANCEL_EVENTS,
        _SANDBOX_DEADLINE,
        _SandboxEvaluator,
        _truncate_result_payload,
    )

    lim_raw = msg["limits"]
    limits = SandboxLimits(
        max_steps=int(lim_raw["max_steps"]),
        timeout_seconds=float(lim_raw["timeout_seconds"]),
        max_output_chars=int(lim_raw["max_output_chars"]),
        max_collection_items=int(lim_raw["max_collection_items"]),
        max_result_bytes=int(lim_raw["max_result_bytes"]),
        max_memory_bytes=int(lim_raw["max_memory_bytes"]),
        max_parallel_workers=int(lim_raw["max_parallel_workers"]),
    )
    _apply_child_rlimit_as(limits.max_memory_bytes)

    client = _ChildRpcClient(sock)
    schemas: Mapping[str, Mapping[str, Any]] = msg.get("schemas") or {}

    def _build_proxy_ns(ns_name: str) -> dict[str, Callable[..., Any]]:
        ns_schema = schemas.get(ns_name) or {}
        return {
            fn_name: _ChildRpcProxy(
                ns_name,
                fn_name,
                client,
                signature=_build_signature_from_schema(entry.get("params")),
                doc=entry.get("doc"),
            )
            for fn_name, entry in ns_schema.items()
        }

    ghidra_proxies = _build_proxy_ns("ghidra")
    triage_proxies = _build_proxy_ns("triage") if "triage" in schemas else None
    extra_proxies: dict[str, Mapping[str, Callable[..., Any]]] | None = None
    for ns_name in schemas:
        if ns_name not in ("ghidra", "triage"):
            if extra_proxies is None:
                extra_proxies = {}
            extra_proxies[ns_name] = _build_proxy_ns(ns_name)

    code = str(msg["code"])
    evaluator = _SandboxEvaluator(
        ghidra_api=ghidra_proxies,
        triage_api=triage_proxies,
        api_docs=msg.get("api_docs"),
        parallel_workers=int(msg.get("parallel_workers", 8)),
        limits=limits,
        extra_namespaces=extra_proxies,
        program_id=msg.get("program_id"),
        is_worker=True,
        baseline_rss=baseline_rss,
        rss_probe=get_process_rss_bytes,
        batch_cancel_callback=client.send_cancel_batch,
        audit_step_callback=client.send_audit_step,
    )
    evaluator._source_lines = code.splitlines()
    client._evaluator_ref = evaluator
    client.start_reader()

    clean = True
    charged_bytes = 0
    dl_tok = _SANDBOX_DEADLINE.set(evaluator._deadline)
    ev_tok = _SANDBOX_CANCEL_EVENTS.set((evaluator._cancel_event,))
    try:
        tree = ast.parse(code, mode="exec")
        raw_result = evaluator.execute(tree)
        evaluator.check_timeout()
        safe_raw = evaluator._json_safe_for_eval(raw_result)
        evaluator.check_timeout()
        safe_result, result_truncated, result_total_bytes = _truncate_result_payload(
            safe_raw, limits.max_result_bytes
        )
        evaluator.check_timeout()
        charged_bytes = evaluator._alloc_bytes_charged
        if charged_bytes >= _GC_TRIGGER_CHARGED_BYTES:
            gc.collect()
        rss_now = get_process_rss_bytes()
        is_truncated = evaluator.truncated or result_truncated
        resp: dict[str, Any] = {
            "t": "done",
            "result": safe_result,
            "logs": evaluator.logs,
            "steps": evaluator.steps,
            "truncated": is_truncated,
            "result_truncated": result_truncated,
            "total_bytes": result_total_bytes,
            "sub_errors": evaluator.sub_errors_summary(),
            "used_parallel": evaluator._used_parallel,
            "rss": rss_now,
            "clean": clean,
        }
        client.send(resp)
    except MemoryError as exc:
        clean = False
        gc.collect()
        err_obj = SandboxError(f"Sandbox worker memory limit exceeded: {exc}")
        client.send({
            "t": "err",
            **_serialize_exception(err_obj),
            "steps": evaluator.steps,
            "used_parallel": evaluator._used_parallel,
            "rss": get_process_rss_bytes(),
            "clean": False,
        })
    except BaseException as exc:
        if isinstance(exc, SandboxTimeoutError) or evaluator._cancel_event.is_set():
            clean = False
        charged_bytes = evaluator._alloc_bytes_charged
        if charged_bytes >= _GC_TRIGGER_CHARGED_BYTES:
            gc.collect()
        client.send({
            "t": "err",
            **_serialize_exception(exc),
            "steps": evaluator.steps,
            "used_parallel": evaluator._used_parallel,
            "rss": get_process_rss_bytes(),
            "clean": clean,
        })
    finally:
        evaluator._cancel_event.set()
        _SANDBOX_CANCEL_EVENTS.reset(ev_tok)
        _SANDBOX_DEADLINE.reset(dl_tok)
        client._evaluator_ref = None
        # Wait briefly for parent to send exec_end_ack so the reader thread exits cleanly
        # before the main loop resumes reading from the socket for the next EXEC.
        if client._reader_thread is not None:
            client._reader_thread.join(timeout=2.0)
        client.stop_reader()
        del evaluator
        if charged_bytes >= _GC_TRIGGER_CHARGED_BYTES:
            gc.collect()
    return clean


def _worker_main(sock_fd: int) -> int:
    sock = socket.fromfd(sock_fd, socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        os.close(sock_fd)
    except OSError:
        pass
    sock.setblocking(True)
    # Pre-import code_sandbox once before signaling READY so warm execs take ~0.4ms.
    import ghidra_mcp.code_sandbox  # noqa: F401

    baseline_rss = get_process_rss_bytes()
    try:
        send_frame(sock, {"t": "ready", "pid": os.getpid(), "rss": baseline_rss})
        while True:
            msg = recv_frame(sock)
            if msg is None:
                break
            mtype = msg.get("t")
            if mtype == "shutdown":
                break
            if mtype == "exec":
                clean = _run_child_exec(sock, msg, baseline_rss)
                if not clean:
                    break
    except (EOFError, OSError, ValueError):
        pass
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return 0


# ---------------------------------------------------------------------------
# Parent-side worker pool & S8 per-session RPC quotas
# ---------------------------------------------------------------------------


class _WorkerHandle:
    __slots__ = ("proc", "sock", "baseline_rss", "exec_count")

    def __init__(self, proc: subprocess.Popen[Any], sock: socket.socket, baseline_rss: int) -> None:
        self.proc = proc
        self.sock = sock
        self.baseline_rss = baseline_rss
        self.exec_count = 0

    def is_alive(self) -> bool:
        return self.proc.poll() is None


class _SandboxWorkerPool:
    def __init__(
        self,
        *,
        max_idle: int = _MAX_IDLE_WORKERS,
        max_execs_per_worker: int = _MAX_EXECS_PER_WORKER,
        recycle_rss_bytes: int = _RECYCLE_RSS_BYTES,
    ) -> None:
        self._max_idle = max_idle
        self._max_execs = max_execs_per_worker
        self._recycle_rss_bytes = recycle_rss_bytes
        self._lock = threading.Lock()
        self._idle: list[_WorkerHandle] = []

    def acquire(self) -> _WorkerHandle:
        while True:
            with self._lock:
                worker = self._idle.pop() if self._idle else None
            if worker is None:
                return self._spawn()
            if worker.is_alive():
                return worker
            _kill_and_reap_process(worker.proc, worker.sock)

    def _spawn(self) -> _WorkerHandle:
        parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        child_fd = child_sock.fileno()
        proc: subprocess.Popen[Any] | None = None
        try:
            proc = subprocess.Popen(
                [sys.executable, "-m", "ghidra_mcp.sandbox_worker", str(child_fd)],
                pass_fds=(child_fd,),
                close_fds=True,
                start_new_session=True,
                env=_sanitized_worker_env(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except Exception:
            parent_sock.close()
            child_sock.close()
            raise
        child_sock.close()

        parent_sock.settimeout(_WORKER_SPAWN_TIMEOUT)
        try:
            msg = recv_frame(parent_sock)
        except Exception as exc:
            _kill_and_reap_process(proc, parent_sock)
            from .code_sandbox import SandboxError

            raise SandboxError(f"Sandbox worker failed startup handshake: {exc}") from exc
        if not msg or msg.get("t") != "ready":
            _kill_and_reap_process(proc, parent_sock)
            from .code_sandbox import SandboxError

            raise SandboxError("Sandbox worker exited before READY handshake")
        parent_sock.settimeout(None)
        child_rss = int(msg.get("rss") or 0)
        parent_probed_rss = get_process_rss_bytes(proc.pid)
        baseline_rss = max(child_rss, parent_probed_rss)
        return _WorkerHandle(proc=proc, sock=parent_sock, baseline_rss=baseline_rss)

    def release(self, worker: _WorkerHandle, *, clean: bool, last_rss: int) -> None:
        worker.exec_count += 1
        reusable = (
            clean
            and worker.is_alive()
            and worker.exec_count < self._max_execs
            and (last_rss <= 0 or last_rss <= self._recycle_rss_bytes)
        )
        if reusable:
            with self._lock:
                if len(self._idle) < self._max_idle:
                    worker.sock.setblocking(True)
                    self._idle.append(worker)
                    return
        # Retire cleanly, then kill & reap if needed.
        try:
            worker.sock.setblocking(True)
            send_frame(worker.sock, {"t": "shutdown"})
        except OSError:
            pass
        try:
            worker.sock.close()
        except OSError:
            pass
        try:
            worker.proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            _kill_and_reap_process(worker.proc)

    def discard(self, worker: _WorkerHandle) -> None:
        _kill_and_reap_process(worker.proc, worker.sock)

    def shutdown_all(self) -> None:
        with self._lock:
            workers = list(self._idle)
            self._idle.clear()
        for w in workers:
            try:
                w.sock.setblocking(True)
                send_frame(w.sock, {"t": "shutdown"})
            except OSError:
                pass
            try:
                w.sock.close()
            except OSError:
                pass
            try:
                w.proc.wait(timeout=1.0)
            except subprocess.TimeoutExpired:
                _kill_and_reap_process(w.proc)


_WORKER_POOL = _SandboxWorkerPool()

def _get_parent_rpc_pool() -> ThreadPoolExecutor:
    from .code_sandbox import _get_sandbox_pool

    return _get_sandbox_pool()


class _SessionQuotaEntry:
    __slots__ = ("sem", "capacity", "active_sessions")

    def __init__(self, capacity: int) -> None:
        self.sem = threading.BoundedSemaphore(capacity)
        self.capacity = capacity
        self.active_sessions = 0


_SESSION_QUOTA_LOCK = threading.Lock()
_SESSION_RPC_QUOTAS: dict[str, _SessionQuotaEntry] = {}


def _acquire_session_quota(session_key: str | None, capacity: int) -> tuple[threading.BoundedSemaphore, str | None]:
    cap = max(1, min(int(capacity), 16))
    if not session_key:
        return threading.BoundedSemaphore(cap), None
    with _SESSION_QUOTA_LOCK:
        entry = _SESSION_RPC_QUOTAS.get(session_key)
        if entry is None:
            entry = _SessionQuotaEntry(cap)
            _SESSION_RPC_QUOTAS[session_key] = entry
        entry.active_sessions += 1
        return entry.sem, session_key


def _release_session_quota(session_key: str | None) -> None:
    if not session_key:
        return
    with _SESSION_QUOTA_LOCK:
        entry = _SESSION_RPC_QUOTAS.get(session_key)
        if entry is not None:
            entry.active_sessions -= 1
            if entry.active_sessions <= 0:
                _SESSION_RPC_QUOTAS.pop(session_key, None)


def shutdown_sandbox_workers() -> None:
    """Terminate and reap all idle sandbox worker processes."""
    _WORKER_POOL.shutdown_all()


atexit.register(shutdown_sandbox_workers)


# ---------------------------------------------------------------------------
# Parent-side authoritative session coordinator
# ---------------------------------------------------------------------------


class _ParentSandboxSession:
    """Authoritative parent-side coordinator for one isolated sandbox execution."""

    def __init__(
        self,
        *,
        worker: _WorkerHandle,
        namespaces: Mapping[str, Mapping[str, Callable[..., Any]]],
        limits: SandboxLimits,
        parallel_workers: int,
        session_deadline: float,
        exec_start: float,
        quota_sem: threading.BoundedSemaphore,
    ) -> None:
        self._worker = worker
        self._namespaces = namespaces
        self._limits = limits
        self._parallel_workers = parallel_workers
        self._session_deadline = session_deadline
        self._exec_start = exec_start
        self._quota_sem = quota_sem

        self._lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._session_cancel_event = threading.Event()
        self._batch_cancel_events: dict[int, threading.Event] = {}
        self._rpc_exceptions: dict[int, BaseException] = {}
        self._next_err_id = 0
        self._closed = False

        # Authoritative parent-side telemetry & side-effect tracking (survives SIGKILL).
        self._in_flight_calls = 0
        self._sub_tool_counts: dict[str, int] = {}
        self._sub_tool_ms: dict[str, float] = {}
        self._sub_tool_max_ms: dict[str, float] = {}
        self._last_sub_tool: str | None = None
        self._sub_errors: list[dict[str, Any]] = []
        self._sub_error_count = 0
        self._committed_writes: list[dict[str, Any]] = []
        self._committed_write_count = 0
        self._used_parallel = False

        # Pre-compute which callables accept cancel_event / deadline.
        self._fn_inject_info: dict[tuple[str, str], tuple[bool, bool, tuple[str, ...]]] = {}
        for ns_name, api in namespaces.items():
            for fn_name, fn in api.items():
                if fn_name.startswith("_"):
                    continue
                acc_cancel = False
                acc_deadline = False
                pos_names: list[str] = []
                try:
                    sig = inspect.signature(fn)
                    for p in sig.parameters.values():
                        if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD):
                            pos_names.append(p.name)
                        if p.name == "cancel_event" and p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
                            acc_cancel = True
                        if p.name == "deadline" and p.kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD):
                            acc_deadline = True
                except (TypeError, ValueError):
                    pass
                self._fn_inject_info[(ns_name, fn_name)] = (acc_cancel, acc_deadline, tuple(pos_names))

    def _get_batch_event(self, batch_id: int) -> threading.Event:
        with self._lock:
            ev = self._batch_cancel_events.get(batch_id)
            if ev is None:
                ev = threading.Event()
                self._batch_cancel_events[batch_id] = ev
            return ev

    def cancel_batch(self, batch_id: int) -> None:
        self._get_batch_event(batch_id).set()

    def _safe_send(self, payload: Mapping[str, Any]) -> None:
        with self._send_lock:
            if self._closed:
                return
            try:
                send_frame(self._worker.sock, payload)
            except OSError:
                pass

    def _record_sub_error(self, tool: str, error_type: str, error_message: str) -> None:
        with self._lock:
            self._sub_error_count += 1
            if len(self._sub_errors) < 3:
                self._sub_errors.append({"tool": tool, "error_type": error_type, "error": str(error_message)[:300]})

    def _record_api_call(self, name: str, elapsed_ms: float) -> None:
        ms = max(0.0, float(elapsed_ms))
        with self._lock:
            self._last_sub_tool = name
            self._sub_tool_counts[name] = self._sub_tool_counts.get(name, 0) + 1
            self._sub_tool_ms[name] = self._sub_tool_ms.get(name, 0.0) + ms
            if ms > self._sub_tool_max_ms.get(name, 0.0):
                self._sub_tool_max_ms[name] = ms

    def _record_committed_write(self, tool: str, args: tuple[Any, ...], kwargs: Mapping[str, Any]) -> None:
        entry: dict[str, Any] = {"tool": tool}
        addr = kwargs.get("address") or kwargs.get("function_address") or kwargs.get("target")
        if addr is None and len(args) >= 2 and isinstance(args[1], (str, int)) and not isinstance(args[1], bool):
            addr = hex(args[1]) if isinstance(args[1], int) else args[1]
        if isinstance(addr, (str, int)) and not isinstance(addr, bool):
            addr_s = hex(addr) if isinstance(addr, int) else str(addr)
            if len(addr_s) <= 64 and "/" not in addr_s and "\\" not in addr_s:
                entry["address"] = addr_s
        name = kwargs.get("new_name") or kwargs.get("name")
        if isinstance(name, str) and name.strip() and len(name) <= 80 and "/" not in name and "\\" not in name:
            entry["name"] = name.strip()
        with self._lock:
            self._committed_write_count += 1
            if len(self._committed_writes) < 50:
                self._committed_writes.append(entry)

    @property
    def total_sub_calls(self) -> int:
        with self._lock:
            return sum(self._sub_tool_counts.values())

    def top_sub_tools(self, limit: int = 10) -> list[dict[str, Any]]:
        with self._lock:
            ranked = sorted(self._sub_tool_ms.items(), key=lambda x: x[1], reverse=True)[: max(1, int(limit))]
            return [{"tool": n, "count": self._sub_tool_counts.get(n, 0), "ms": round(ms, 2)} for n, ms in ranked]

    def sub_errors_summary(self) -> dict[str, Any] | None:
        with self._lock:
            return None if self._sub_error_count == 0 else {"count": self._sub_error_count, "samples": list(self._sub_errors)}

    def make_timeout_error(self, *, steps: int = 0) -> Exception:
        from .code_sandbox import SandboxTimeoutError

        with self._lock:
            last_tool = self._last_sub_tool
            used_parallel = self._used_parallel
            active_workers = self._in_flight_calls if used_parallel else 0
            committed = list(self._committed_writes)
            total_committed = self._committed_write_count
            total_sub_ms = sum(self._sub_tool_ms.values())
            slowest_tool: str | None = None
            slowest_total_ms = 0.0
            slowest_max_ms = 0.0
            slowest_count = 0
            if self._sub_tool_ms:
                slowest_tool, slowest_total_ms = max(self._sub_tool_ms.items(), key=lambda kv: kv[1])
                slowest_max_ms = self._sub_tool_max_ms.get(slowest_tool, 0.0)
                slowest_count = self._sub_tool_counts.get(slowest_tool, 0)

        elapsed_s = max(0.0, time.monotonic() - self._exec_start)
        prefix = (
            f"Execution exceeded timeout_seconds ({self._limits.timeout_seconds}s; "
            f"elapsed={elapsed_s:.2f}s, steps={steps}). "
        )
        budget_ms = max(1.0, self._limits.timeout_seconds * 1000.0)
        sub_tool_dominated = slowest_tool is not None and (
            steps <= 20 or total_sub_ms >= budget_ms * 0.5 or slowest_max_ms >= 1000.0
        )
        if sub_tool_dominated and slowest_tool:
            stats = f"calls={slowest_count}, max={slowest_max_ms:.0f}ms, total={slowest_total_ms:.0f}ms"
            if used_parallel:
                msg = (
                    prefix
                    + f"Hint: slowest sub-tool {slowest_tool!r} ({stats}) exceeded the time budget even with parallel(); "
                    + "narrow the scan range/query, combine filters into a single pass, reduce batch size, or increase timeout_seconds (up to 120s)."
                )
            else:
                msg = (
                    prefix
                    + f"Hint: {slowest_tool!r} ({stats}) exceeded the time budget; "
                    + "increase timeout_seconds (up to 120s) or narrow query/filter parameters."
                )
        elif steps <= 20:
            msg = (
                prefix
                + f"Hint: {f'{last_tool!r}' if last_tool else 'a blocking sub-tool call'} exceeded the time budget; "
                + "increase timeout_seconds (up to 120s) or narrow query/filter parameters."
            )
        elif used_parallel:
            msg = prefix + "Hint: script already used parallel(); reduce per-item work, narrow queries/ranges, or increase timeout_seconds (up to 120s)."
        else:
            msg = prefix + "Hint: prefer native search(kind='memory') or chunked parallel() instead of large single-script loops."

        if committed:
            ops_json = json.dumps(committed, ensure_ascii=False, separators=(",", ":"))
            extra = f" (total={total_committed})" if total_committed > len(committed) else ""
            msg += (
                f" WARNING: partial_side_effects=True retry_safe=False; "
                f"committed_operations={ops_json}{extra}. Do not blindly retry already-committed writes."
            )
            return SandboxTimeoutError(
                msg,
                committed_operations=committed,
                partial_side_effects=True,
                retry_safe=False,
                active_workers=active_workers,
            )
        return SandboxTimeoutError(msg, active_workers=active_workers)

    def handle_audit_step(self, msg: Mapping[str, Any]) -> None:
        from . import code_sandbox

        tool = str(msg.get("tool") or "")
        elapsed_ms = float(msg.get("elapsed_ms") or 0.0)
        self._record_api_call(tool, elapsed_ms)
        status = str(msg.get("status") or "ok")
        error_type = msg.get("error_type")
        error_message = msg.get("error_message")
        if status != "ok" and error_type:
            self._record_sub_error(tool, str(error_type), str(error_message or ""))
        code_sandbox.record_sandbox_step_audit(
            step_index=int(msg.get("step_index") or 0),
            tool=tool,
            started_at=float(msg.get("started_at") or time.time()),
            ended_at=float(msg.get("ended_at") or time.time()),
            args=tuple(decode_ipc_value(msg.get("args") or [])),
            kwargs=dict(decode_ipc_value(msg.get("kwargs") or {})),
            output=decode_ipc_value(msg.get("output")),
            status=status,
            error_type=str(error_type) if error_type is not None else None,
            error_message=str(error_message) if error_message is not None else None,
        )

    def dispatch_rpc(self, req: Mapping[str, Any]) -> None:
        pool = _get_parent_rpc_pool()
        ctx = contextvars.copy_context()
        pool.submit(ctx.run, self._run_rpc, req)

    def _run_rpc(self, req: Mapping[str, Any]) -> None:
        from . import code_sandbox
        from .code_sandbox import (
            _SANDBOX_CANCEL_EVENTS,
            _SANDBOX_DEADLINE,
            _WRITE_SUB_TOOLS,
            _ParallelCancelledError,
            _extract_structured_sub_error,
        )

        req_id = int(req["id"])
        ns = str(req["ns"])
        fn_name = str(req["fn"])
        full_name = f"{ns}.{fn_name}"
        batch_id_raw = req.get("batch")
        batch_id = int(batch_id_raw) if batch_id_raw is not None else None
        if batch_id is not None:
            with self._lock:
                self._used_parallel = True
        step_idx = int(req.get("step") or 0)
        suppress_audit = bool(req.get("suppress_audit", False))
        batch_ev = self._get_batch_event(batch_id) if batch_id is not None else None

        # Acquire S8 per-session concurrency quota slot before executing the parent tool.
        acquired = False
        while not acquired:
            if self._session_cancel_event.is_set() or (batch_ev is not None and batch_ev.is_set()):
                self._safe_send({
                    "t": "call_err",
                    "id": req_id,
                    "exc_type": "SandboxError",
                    "msg": "sandbox execution cancelled",
                })
                return
            rem = self._session_deadline - time.monotonic()
            if rem <= 0.0:
                self._session_cancel_event.set()
                err = self.make_timeout_error(steps=step_idx)
                self._safe_send({"t": "call_err", "id": req_id, **_serialize_exception(err)})
                return
            acquired = self._quota_sem.acquire(timeout=min(0.05, rem))

        args = tuple(decode_ipc_value(req.get("args") or []))
        kwargs = dict(decode_ipc_value(req.get("kw") or {}))
        # Always strip script-supplied deadline/cancel_event; parent injects real ones below.
        kwargs.pop("deadline", None)
        kwargs.pop("cancel_event", None)

        ns_map = self._namespaces.get(ns)
        real_fn = ns_map.get(fn_name) if ns_map else None
        if real_fn is None:
            self._quota_sem.release()
            self._safe_send({
                "t": "call_err",
                "id": req_id,
                "exc_type": "SandboxError",
                "msg": f"Unknown API '{full_name}'",
            })
            return

        acc_cancel, acc_deadline, pos_names = self._fn_inject_info.get((ns, fn_name), (False, False, ()))
        pos_bound = set(pos_names[: len(args)])
        events_tuple = (self._session_cancel_event, batch_ev) if batch_ev is not None else (self._session_cancel_event,)
        if acc_cancel and "cancel_event" not in pos_bound:
            kwargs["cancel_event"] = batch_ev if batch_ev is not None else self._session_cancel_event
        if acc_deadline and "deadline" not in pos_bound:
            kwargs["deadline"] = self._session_deadline

        with self._lock:
            self._in_flight_calls += 1
            self._last_sub_tool = full_name

        dl_tok = _SANDBOX_DEADLINE.set(self._session_deadline)
        ev_tok = _SANDBOX_CANCEL_EVENTS.set(events_tuple)
        t0, wall_start = time.monotonic(), time.time()
        result: Any = None
        out_exc: BaseException | None = None
        step_status = "ok"
        step_error_type: str | None = None
        step_error_message: str | None = None
        try:
            if self._session_cancel_event.is_set():
                raise self.make_timeout_error(steps=step_idx)
            if batch_ev is not None and batch_ev.is_set():
                raise _ParallelCancelledError("parallel() batch cancelled after sibling task error")
            result = real_fn(*args, **kwargs)
            if (struct_err := _extract_structured_sub_error(result)) is not None:
                step_status, step_error_type, step_error_message = struct_err
                self._record_sub_error(full_name, step_error_type, step_error_message)
        except BaseException as exc:
            out_exc = exc
            step_status = "error"
            step_error_type = type(exc).__name__
            step_error_message = str(exc)
            self._record_sub_error(full_name, step_error_type, step_error_message)
            with self._lock:
                self._next_err_id += 1
                err_id = self._next_err_id
                self._rpc_exceptions[err_id] = exc
            self._safe_send({"t": "call_err", "id": req_id, **_serialize_exception(exc, err_id=err_id)})
        else:
            if fn_name in _WRITE_SUB_TOOLS and kwargs.get("dry_run") is not True:
                if not (isinstance(result, Mapping) and result.get("ok") is False):
                    self._record_committed_write(full_name, args, kwargs)
            self._safe_send({"t": "call_ok", "id": req_id, "val": encode_ipc_value(result)})
        finally:
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            with self._lock:
                self._in_flight_calls = max(0, self._in_flight_calls - 1)
            _SANDBOX_CANCEL_EVENTS.reset(ev_tok)
            _SANDBOX_DEADLINE.reset(dl_tok)
            if not suppress_audit:
                self._record_api_call(full_name, elapsed_ms)
                code_sandbox.record_sandbox_step_audit(
                    step_index=step_idx,
                    tool=full_name,
                    started_at=wall_start,
                    ended_at=time.time(),
                    args=args,
                    kwargs=kwargs,
                    output=None if out_exc is not None else result,
                    status=step_status,
                    error_type=step_error_type,
                    error_message=step_error_message,
                )
            self._quota_sem.release()


def execute_isolated_sandbox_script(
    code: str,
    *,
    ghidra_api: Mapping[str, Callable[..., Any]],
    triage_api: Mapping[str, Callable[..., Any]] | None,
    api_docs: Mapping[str, str] | None,
    parallel_workers: int,
    limits: SandboxLimits,
    extra_namespaces: Mapping[str, Mapping[str, Callable[..., Any]]] | None,
    program_id: str | None,
) -> dict[str, Any]:
    """Run ``code`` inside an isolated killable subprocess worker with parent-side RPC."""
    from . import code_sandbox
    from .code_sandbox import SandboxError, SandboxTimeoutError

    namespaces: dict[str, Mapping[str, Callable[..., Any]]] = {"ghidra": ghidra_api}
    if triage_api is not None:
        namespaces["triage"] = triage_api
    if extra_namespaces:
        for ns_name, ns_api in extra_namespaces.items():
            namespaces[ns_name] = ns_api

    schemas = {ns_name: _serialize_api_schema(api) for ns_name, api in namespaces.items()}

    # Determine S8 per-session concurrency quota from active audit context (if any).
    session_key: str | None = None
    try:
        from .audit_log import current_audit_context

        ctx = current_audit_context()
        if isinstance(ctx, Mapping):
            raw_sid = ctx.get("mcp_session_id")
            if isinstance(raw_sid, str) and raw_sid.strip():
                session_key = raw_sid.strip()
    except Exception:
        session_key = None

    quota_cap = max(1, min(int(parallel_workers), int(limits.max_parallel_workers), 16))
    quota_sem, tracked_session_key = _acquire_session_quota(session_key, quota_cap)

    worker: _WorkerHandle | None = None
    try:
        # CRITICAL CLOCK RULE: acquire & complete READY handshake BEFORE starting script deadline.
        worker = _WORKER_POOL.acquire()
        exec_start = time.monotonic()
        session_deadline = exec_start + limits.timeout_seconds
        grace_seconds = min(0.05, max(0.01, limits.timeout_seconds * 0.1))

        session = _ParentSandboxSession(
            worker=worker,
            namespaces=namespaces,
            limits=limits,
            parallel_workers=parallel_workers,
            session_deadline=session_deadline,
            exec_start=exec_start,
            quota_sem=quota_sem,
        )

        exec_payload = {
            "t": "exec",
            "code": code,
            "limits": {
                "max_steps": limits.max_steps,
                "timeout_seconds": limits.timeout_seconds,
                "max_output_chars": limits.max_output_chars,
                "max_collection_items": limits.max_collection_items,
                "max_result_bytes": limits.max_result_bytes,
                "max_memory_bytes": limits.max_memory_bytes,
                "max_parallel_workers": limits.max_parallel_workers,
            },
            "parallel_workers": parallel_workers,
            "program_id": program_id,
            "api_docs": dict(api_docs) if api_docs else None,
            "schemas": schemas,
        }

        worker_released = False
        steps = 0
        final_msg: dict[str, Any] | None = None

        with code_sandbox.audit_sandbox_execution(), code_sandbox.obs_span("sandbox.exec") as sandbox_span:
            try:
                worker.sock.setblocking(True)
                send_frame(worker.sock, exec_payload)
                worker.sock.setblocking(False)
                reader = _NonBlockingFrameReader()
                sel = selectors.DefaultSelector()
                sel.register(worker.sock, selectors.EVENT_READ)
                deadline_triggered_at: float | None = None
                try:
                    while final_msg is None:
                        now = time.monotonic()
                        # 1. Parent live-RSS watchdog (layer 3 of memory enforcement).
                        child_rss = get_process_rss_bytes(worker.proc.pid)
                        if child_rss > 0 and (child_rss - worker.baseline_rss) > limits.max_memory_bytes:
                            session._closed = True
                            session._session_cancel_event.set()
                            _WORKER_POOL.discard(worker)
                            worker_released = True
                            delta_mb = (child_rss - worker.baseline_rss) / (1024.0 * 1024.0)
                            cap_mb = limits.max_memory_bytes / (1024.0 * 1024.0)
                            raise SandboxError(
                                f"Sandbox worker exceeded max_memory_bytes ({delta_mb:.1f} MiB > {cap_mb:.1f} MiB) and was terminated"
                            )

                        # 2. Parent wall-clock deadline + SIGKILL enforcement.
                        if now > session_deadline:
                            if deadline_triggered_at is None:
                                deadline_triggered_at = now
                                session._session_cancel_event.set()
                                session._safe_send({"t": "cancel_exec"})
                            elif (now - deadline_triggered_at) >= grace_seconds:
                                session._closed = True
                                _WORKER_POOL.discard(worker)
                                worker_released = True
                                raise session.make_timeout_error(steps=steps)

                        # 3. Poll socket up to 25ms tick.
                        tick = _WATCHDOG_TICK_SECONDS
                        if deadline_triggered_at is not None:
                            tick = min(tick, max(0.002, grace_seconds - (now - deadline_triggered_at)))
                        elif session_deadline - now < tick:
                            tick = max(0.002, session_deadline - now)

                        events = sel.select(timeout=tick)
                        if events:
                            frames = reader.read_available(worker.sock)
                            for frame in frames:
                                ftype = frame.get("t")
                                if ftype == "call":
                                    session.dispatch_rpc(frame)
                                elif ftype == "cancel_batch":
                                    if (bid := frame.get("batch")) is not None:
                                        session.cancel_batch(int(bid))
                                elif ftype == "audit_step":
                                    session.handle_audit_step(frame)
                                elif ftype in ("done", "err"):
                                    final_msg = frame
                                    break
                            if final_msg is not None:
                                break
                            if reader.eof:
                                session._closed = True
                                _WORKER_POOL.discard(worker)
                                worker_released = True
                                if deadline_triggered_at is not None or time.monotonic() > session_deadline:
                                    raise session.make_timeout_error(steps=steps)
                                rc = worker.proc.returncode
                                raise SandboxError(f"Sandbox worker terminated unexpectedly (exit code {rc})")
                finally:
                    sel.close()

                # Acknowledge completion so child's RPC reader thread exits cleanly before reuse.
                if final_msg is not None:
                    steps = int(final_msg.get("steps") or 0)
                    if final_msg.get("used_parallel"):
                        with session._lock:
                            session._used_parallel = True
                    session._safe_send({"t": "exec_end_ack"})
                    session._closed = True
                    clean = bool(final_msg.get("clean", False))
                    last_rss = int(final_msg.get("rss") or 0)
                    _WORKER_POOL.release(worker, clean=clean, last_rss=last_rss)
                    worker_released = True

                    if final_msg.get("t") == "err":
                        # If error originated from a parent RPC call, re-raise the exact original exception!
                        if (rpc_err_id := final_msg.get("rpc_err_id")) is not None:
                            orig_exc = session._rpc_exceptions.get(int(rpc_err_id))
                            if orig_exc is not None:
                                raise orig_exc
                        exc = _deserialize_exception(final_msg, in_parent=True)
                        if isinstance(exc, SandboxTimeoutError):
                            # Enrich with parent's authoritative committed writes / active_workers if child missed any.
                            with session._lock:
                                parent_committed = list(session._committed_writes)
                                active_w = session._in_flight_calls if session._used_parallel else 0
                            if parent_committed and not exc.committed_operations:
                                raise session.make_timeout_error(steps=steps)
                            if active_w > exc.active_workers:
                                exc.active_workers = active_w
                                exc.detail["active_workers"] = active_w
                        raise exc
            finally:
                session._session_cancel_event.set()
                session._closed = True
                if worker is not None and not worker_released:
                    _WORKER_POOL.discard(worker)
                    worker_released = True
                total_sub_calls = session.total_sub_calls
                code_sandbox.record_sandbox_stats(steps, total_sub_calls)
                if sandbox_span is not None:
                    try:
                        sandbox_span.set_attribute("sandbox.steps", steps)
                        sandbox_span.set_attribute("sandbox.sub_calls", total_sub_calls)
                        if top_tools := session.top_sub_tools(10):
                            sandbox_span.set_attribute(
                                "sandbox.top_sub_tools",
                                json.dumps(top_tools, ensure_ascii=False, separators=(",", ":")),
                            )
                    except Exception:
                        pass

        assert final_msg is not None
        is_truncated = bool(final_msg.get("truncated", False))
        result_truncated = bool(final_msg.get("result_truncated", False))
        payload: dict[str, Any] = {
            "ok": True,
            "result": final_msg.get("result"),
            "logs": list(final_msg.get("logs") or []),
            "steps": steps,
            "elapsed_ms": round((time.monotonic() - exec_start) * 1000.0, 3),
            "truncated": is_truncated,
        }
        if result_truncated:
            payload["total_bytes"] = int(final_msg.get("total_bytes") or 0)
        sub_errors = session.sub_errors_summary() or final_msg.get("sub_errors")
        if sub_errors is not None:
            payload["sub_errors"] = sub_errors
            payload["has_sub_errors"] = True
            payload["analysis_status"] = "partial"
        elif is_truncated:
            payload["analysis_status"] = "partial"
        else:
            payload["analysis_status"] = "complete"
        return payload
    finally:
        _release_session_quota(tracked_session_key)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(2)
    sys.exit(_worker_main(int(sys.argv[1])))
