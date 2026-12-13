"""OPT-64 regression tests for code_sandbox.py (P0-4 + P0-6 + P1-2).

Covers:
1. Optional ``program_id`` binding (``program_id``, ``pid``, ``PID``) + self-contained cookbook with ``memory_read_batch``.
2. ``_ApiCallable`` first-arg ``program_id`` auto-prepend (bound or single open program) & clear ``ToolInputError`` on int/0x address.
3. ``_ALLOWED_EXCEPT_TYPES`` builtins & ``isinstance(..., Exception)`` without ``NameError`` (preserving security invariants).
4. UTF-16 text encodings (``utf-16``, ``utf-16-le``, ``utf-16le``, ``utf-16-be``, ``utf-16be``).
5. Expanded ``_GHIDRA_KWARG_ALIASES`` (``pattern_hex``, ``text``, ``start`` -> ``offset``).
6. Committed side-effects tracking on ``SandboxTimeoutError`` (``committed_operations``, ``partial_side_effects=True``, ``retry_safe=False``).
7. ``parallel()`` shared cancel flag aborting in-flight sibling loops on error & structured ``__error__`` dict when ``ignore_errors=True``.
"""

from __future__ import annotations

import threading
import time
from typing import Any

import pytest

from ghidra_mcp.code_sandbox import (
    SandboxLimits,
    SandboxSecurityError,
    SandboxTimeoutError,
    execute_sandbox_script,
)
from ghidra_mcp.tools.navigation import ToolInputError

_PID32 = "0123456789abcdef0123456789abcdef"
_PID32_ALT = "fedcba9876543210fedcba9876543210"


# ---------------------------------------------------------------------------
# 1. program_id binding & cookbook
# ---------------------------------------------------------------------------


def test_program_id_binding_and_cookbook() -> None:
    seen: list[tuple[str, str]] = []

    def function_get(program_id: str, address: str) -> dict[str, Any]:
        seen.append((program_id, address))
        return {"program_id": program_id, "address": address}

    out = execute_sandbox_script(
        """
r1 = ghidra.function_get(program_id, "0x1000")
r2 = ghidra.function_get(pid, "0x2000")
r3 = ghidra.function_get(PID, "0x3000")
help_all = help()
cookbook = help("cookbook")
result = {
    "ids": [program_id, pid, PID],
    "dir_has": ["program_id" in dir(), "pid" in dir(), "PID" in dir()],
    "r": [r1["program_id"], r2["program_id"], r3["program_id"]],
    "help_all": help_all,
    "cookbook": cookbook,
}
""",
        ghidra_api={"function_get": function_get},
        program_id=f"  {_PID32}  ",
    )
    assert out["ok"] is True
    assert out["result"]["ids"] == [_PID32, _PID32, _PID32]
    assert out["result"]["dir_has"] == [True, True, True]
    assert out["result"]["r"] == [_PID32, _PID32, _PID32]
    assert seen == [(_PID32, "0x1000"), (_PID32, "0x2000"), (_PID32, "0x3000")]

    cookbook = out["result"]["cookbook"]
    assert "pid" in cookbook
    assert "program_id" in cookbook
    assert "ghidra.memory_read_batch" in cookbook
    assert any("ghidra.memory_read_batch" in line for line in out["result"]["help_all"])

    # When program_id is omitted, pid/program_id/PID are not pre-bound.
    with pytest.raises(NameError):
        execute_sandbox_script("result = pid", ghidra_api={})

    # Non-string program_id is rejected cleanly.
    with pytest.raises(ToolInputError):
        execute_sandbox_script("result = 1", ghidra_api={}, program_id=12345)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 2. _ApiCallable first-arg program_id auto-prepend & ToolInputError guard
# ---------------------------------------------------------------------------


def test_first_arg_auto_prepend_from_bound_program_id() -> None:
    calls: list[dict[str, Any]] = []

    def memory_read(program_id: str, address: str | int, length: int = 64) -> dict[str, Any]:
        calls.append({"program_id": program_id, "address": address, "length": length})
        return {"program_id": program_id, "address": address, "length": length, "hex": "aa" * length}

    out = execute_sandbox_script(
        """
r_int = ghidra.memory_read(0x1035f8000, 16)
r_hex = ghidra.memory_read("0x1035f8010", size=8)
r_explicit = ghidra.memory_read(pid, "0x1035f8020", 4)
raw = ghidra.memory_read_bytes(0x1035f8030, 4)
result = {"r_int": r_int, "r_hex": r_hex, "r_explicit": r_explicit, "raw_len": len(raw)}
""",
        ghidra_api={"memory_read": memory_read},
        program_id=_PID32,
    )
    assert out["ok"] is True
    assert out["result"]["r_int"]["program_id"] == _PID32
    assert out["result"]["r_int"]["address"] == 0x1035F8000
    assert out["result"]["r_int"]["length"] == 16
    assert out["result"]["r_hex"]["program_id"] == _PID32
    assert out["result"]["r_hex"]["address"] == "0x1035f8010"
    assert out["result"]["r_hex"]["length"] == 8
    assert out["result"]["r_explicit"]["program_id"] == _PID32
    assert out["result"]["raw_len"] == 4


def test_first_arg_auto_prepend_from_single_open_program() -> None:
    def program_list() -> list[dict[str, Any]]:
        return [{"program_id": _PID32, "name": "target.bin", "open": True}]

    def decompile_function(program_id: str, address: str | int) -> dict[str, Any]:
        return {"program_id": program_id, "address": address}

    out = execute_sandbox_script(
        """
r1 = ghidra.decompile(0x10004000)
r2 = ghidra.decompile("0x10005000")
result = [r1, r2]
""",
        ghidra_api={"program_list": program_list, "decompile_function": decompile_function},
    )
    assert out["ok"] is True
    assert out["result"] == [
        {"program_id": _PID32, "address": 0x10004000},
        {"program_id": _PID32, "address": "0x10005000"},
    ]


def test_first_arg_int_without_default_raises_clear_tool_input_error() -> None:
    called = False

    def memory_read(program_id: str, address: str | int, length: int = 64) -> dict[str, Any]:
        nonlocal called
        called = True
        return {"program_id": program_id, "address": address, "length": length}

    def program_list_multi() -> list[dict[str, Any]]:
        return [{"program_id": _PID32}, {"program_id": _PID32_ALT}]

    # Multi-program workspace (ambiguous) -> must NOT prepend, must raise clear ToolInputError.
    with pytest.raises(ToolInputError) as exc_info:
        execute_sandbox_script(
            "ghidra.memory_read(4351628864, 64)",
            ghidra_api={"program_list": program_list_multi, "memory_read": memory_read},
        )
    assert not called
    msg = str(exc_info.value)
    assert "32-hex program_id" in msg
    assert hex(4351628864) in msg
    assert "Signature:" in msg
    assert "memory_read" in msg

    # 0x... hex string passed as first arg when arity is satisfied -> clear ToolInputError.
    with pytest.raises(ToolInputError) as exc_hex:
        execute_sandbox_script(
            'ghidra.memory_read("0x1035f8000", 64)',
            ghidra_api={"program_list": program_list_multi, "memory_read": memory_read},
        )
    assert not called
    assert "32-hex program_id" in str(exc_hex.value)
    assert "0x1035f8000" in str(exc_hex.value)
    assert "Signature:" in str(exc_hex.value)


# ---------------------------------------------------------------------------
# 3. _ALLOWED_EXCEPT_TYPES builtins & isinstance(..., Exception)
# ---------------------------------------------------------------------------


def test_allowed_exception_types_in_builtins_and_isinstance() -> None:
    out = execute_sandbox_script(
        """
e_val = ValueError("bad value")
e_rt = RuntimeError("boom")
result = {
    "dict_is_exc": isinstance({"error": "x"}, Exception),
    "str_is_exc": isinstance("err", Exception),
    "val_is_exc": isinstance(e_val, Exception),
    "val_is_val": isinstance(e_val, ValueError),
    "val_is_tuple": isinstance(e_val, (KeyError, ValueError, TypeError)),
    "rt_is_val": isinstance(e_rt, ValueError),
    "rt_is_rt": isinstance(e_rt, RuntimeError),
    "type_check": type(e_val) is ValueError,
    "exc_name": Exception.__name__,
    "all_names": [
        Exception.__name__, ValueError.__name__, TypeError.__name__,
        KeyError.__name__, NameError.__name__, IndexError.__name__,
        RuntimeError.__name__, ZeroDivisionError.__name__, AttributeError.__name__,
    ],
}
""",
        ghidra_api={},
    )
    assert out["ok"] is True
    assert out["result"]["dict_is_exc"] is False
    assert out["result"]["str_is_exc"] is False
    assert out["result"]["val_is_exc"] is True
    assert out["result"]["val_is_val"] is True
    assert out["result"]["val_is_tuple"] is True
    assert out["result"]["rt_is_val"] is False
    assert out["result"]["rt_is_rt"] is True
    assert out["result"]["type_check"] is True
    assert out["result"]["exc_name"] == "Exception"
    assert len(out["result"]["all_names"]) == 9

    # Security boundaries must remain airtight.
    for blocked in (
        "Exception.__class__",
        "ValueError.__subclasses__()",
        'ValueError("x").__traceback__',
        'ValueError("x").with_traceback(None)',
        'raise ValueError("x")',
    ):
        with pytest.raises(SandboxSecurityError):
            execute_sandbox_script(blocked, ghidra_api={})

    for disallowed_name in ("BaseException", "SandboxError", "SandboxTimeoutError"):
        with pytest.raises(NameError):
            execute_sandbox_script(f"isinstance(1, {disallowed_name})", ghidra_api={})


# ---------------------------------------------------------------------------
# 4. UTF-16 text encodings
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("enc", ["utf-16", "utf-16-le", "utf-16le", "utf-16-be", "utf-16be", "UTF-16-LE"])
def test_utf16_encodings_allowed(enc: str) -> None:
    out = execute_sandbox_script(
        f"""
text = "Hello世界"
raw = text.encode({enc!r})
raw_ctor = bytes(text, {enc!r})
decoded = raw.decode({enc!r})
ba_decoded = bytearray(raw).decode({enc!r})
result = {{"eq": raw == raw_ctor, "decoded": decoded, "ba_decoded": ba_decoded, "len": len(raw)}}
""",
        ghidra_api={},
    )
    assert out["ok"] is True
    assert out["result"]["eq"] is True
    assert out["result"]["decoded"] == "Hello世界"
    assert out["result"]["ba_decoded"] == "Hello世界"
    assert out["result"]["len"] >= 14


def test_disallowed_encoding_still_blocked() -> None:
    with pytest.raises(SandboxSecurityError, match="Encoding"):
        execute_sandbox_script('"abc".encode("utf-7")', ghidra_api={})


# ---------------------------------------------------------------------------
# 5. Expanded _GHIDRA_KWARG_ALIASES
# ---------------------------------------------------------------------------


def test_expanded_ghidra_kwarg_aliases() -> None:
    def memory_search(program_id: str, hex_pattern: str, max_results: int = 50) -> dict[str, Any]:
        return {"program_id": program_id, "hex_pattern": hex_pattern, "max_results": max_results}

    def comment_set(program_id: str, address: str, kind: str, text: str) -> dict[str, Any]:
        return {"program_id": program_id, "address": address, "kind": kind, "text": text}

    def functions_list(program_id: str, contains: str | None = None, offset: int = 0, limit: int = 50) -> dict[str, Any]:
        return {"program_id": program_id, "contains": contains, "offset": offset, "limit": limit}

    def range_tool(program_id: str, start: int, offset: int = 0) -> dict[str, Any]:
        return {"program_id": program_id, "start": start, "offset": offset}

    out = execute_sandbox_script(
        """
result = {
    "ms": ghidra.memory_search(pid, pattern_hex="de ad be ef"),
    "cs": ghidra.comment_set(pid, "0x1000", "plate", text="keep text"),
    "fn_start": ghidra.functions_list(pid, start=40, limit=10),
    "fn_text": ghidra.functions_list(pid, text="crypto"),
    "range_keeps_start": ghidra.range_tool(pid, start=99),
}
""",
        ghidra_api={
            "memory_search": memory_search,
            "comment_set": comment_set,
            "functions_list": functions_list,
            "range_tool": range_tool,
        },
        program_id=_PID32,
    )
    assert out["ok"] is True
    assert out["result"]["ms"] == {"program_id": _PID32, "hex_pattern": "de ad be ef", "max_results": 50}
    assert out["result"]["cs"] == {"program_id": _PID32, "address": "0x1000", "kind": "plate", "text": "keep text"}
    assert out["result"]["fn_start"] == {"program_id": _PID32, "contains": None, "offset": 40, "limit": 10}
    assert out["result"]["fn_text"] == {"program_id": _PID32, "contains": "crypto", "offset": 0, "limit": 50}
    assert out["result"]["range_keeps_start"] == {"program_id": _PID32, "start": 99, "offset": 0}


# ---------------------------------------------------------------------------
# 6. Committed side-effects on SandboxTimeoutError
# ---------------------------------------------------------------------------


def test_timeout_reports_committed_write_side_effects() -> None:
    def function_rename(program_id: str, address: str, new_name: str) -> dict[str, Any]:
        return {"ok": True, "address": address, "new_name": new_name}

    def comment_set(program_id: str, address: str, kind: str, text: str) -> dict[str, Any]:
        return {"ok": True, "address": address}

    def data_type_set(program_id: str, address: str, name: str) -> dict[str, Any]:
        return {"ok": True, "address": address, "name": name}

    def slow_read(program_id: str) -> dict[str, Any]:
        time.sleep(0.12)
        return {"ok": True}

    with pytest.raises(SandboxTimeoutError) as exc_info:
        execute_sandbox_script(
            """
ghidra.function_rename(pid, "0x1000", new_name="aes_encrypt")
ghidra.comment_set(pid, "0x1000", "plate", "confirmed AES")
ghidra.data_type_set(pid, "0x2000", name="uint32_t")
ghidra.slow_read(pid)
""",
            ghidra_api={
                "function_rename": function_rename,
                "comment_set": comment_set,
                "data_type_set": data_type_set,
                "slow_read": slow_read,
            },
            limits=SandboxLimits(timeout_seconds=0.05),
            program_id=_PID32,
        )

    exc = exc_info.value
    assert exc.partial_side_effects is True
    assert exc.retry_safe is False
    assert len(exc.committed_operations) == 3
    tools = [op["tool"] for op in exc.committed_operations]
    assert tools == ["ghidra.function_rename", "ghidra.comment_set", "ghidra.data_type_set"]
    assert exc.committed_operations[0]["address"] == "0x1000"
    assert exc.committed_operations[0]["name"] == "aes_encrypt"
    assert exc.detail == {
        "committed_operations": exc.committed_operations,
        "partial_side_effects": True,
        "retry_safe": False,
    }
    msg = str(exc)
    assert "partial_side_effects=True" in msg
    assert "retry_safe=False" in msg
    assert "committed_operations=" in msg
    assert "ghidra.function_rename" in msg


def test_timeout_without_committed_writes_is_retry_safe() -> None:
    def failing_write(program_id: str, address: str, new_name: str) -> dict[str, Any]:
        raise RuntimeError("locked")

    def dry_write(program_id: str, address: str, dry_run: bool = False) -> dict[str, Any]:
        return {"ok": True, "dry_run": dry_run}

    def slow_read(program_id: str) -> dict[str, Any]:
        time.sleep(0.1)
        return {"ok": True}

    with pytest.raises(SandboxTimeoutError) as exc_info:
        execute_sandbox_script(
            """
try:
    ghidra.function_rename(pid, "0x1000", "nope")
except Exception:
    pass
ghidra.apply_deobfuscation(pid, "0x1000", dry_run=True)
ghidra.slow_read(pid)
""",
            ghidra_api={
                "function_rename": failing_write,
                "apply_deobfuscation": dry_write,
                "slow_read": slow_read,
            },
            limits=SandboxLimits(timeout_seconds=0.04),
            program_id=_PID32,
        )

    exc = exc_info.value
    assert exc.committed_operations == []
    assert exc.partial_side_effects is False
    assert exc.retry_safe is True
    assert "partial_side_effects=True" not in str(exc)


# ---------------------------------------------------------------------------
# 7. parallel() cancellation & ignore_errors structured shape
# ---------------------------------------------------------------------------


def test_parallel_ignore_errors_returns_structured_error_shape() -> None:
    def work(x: int) -> dict[str, Any]:
        if x == 2:
            raise ValueError("bad item 2")
        if x == 4:
            raise KeyError("missing 4")
        return {"ok": True, "x": x}

    out = execute_sandbox_script(
        "result = parallel(ghidra.work, [1, 2, 3, 4], max_workers=4, ignore_errors=True)",
        ghidra_api={"work": work},
    )
    assert out["ok"] is True
    res = out["result"]
    assert res[0] == {"ok": True, "x": 1}
    assert res[1] == {"__error__": True, "error": "bad item 2", "error_type": "ValueError"}
    assert res[2] == {"ok": True, "x": 3}
    assert res[3]["__error__"] is True
    assert res[3]["error_type"] == "KeyError"
    assert "missing 4" in res[3]["error"]


def test_parallel_cancel_flag_aborts_in_flight_sibling_loops_immediately() -> None:
    sibling_calls = 0
    calls_lock = threading.Lock()
    sibling_started = threading.Event()

    def step_api(worker_id: int, iteration: int) -> int:
        nonlocal sibling_calls
        if worker_id == 0:
            # Wait briefly so siblings are definitely inside their loops, then fail.
            sibling_started.wait(0.5)
            time.sleep(0.02)
            raise RuntimeError("boom in worker 0")
        with calls_lock:
            sibling_calls += 1
        sibling_started.set()
        time.sleep(0.015)
        return iteration

    script = """
def worker(wid):
    if wid == 0:
        return ghidra.step(0, 0)
    for i in range(200):
        try:
            ghidra.step(wid, i)
        except Exception:
            pass
    return wid

result = parallel(worker, [0, 1, 2, 3], max_workers=4, ignore_errors=False)
"""
    t0 = time.monotonic()
    with pytest.raises(RuntimeError, match="boom in worker 0"):
        execute_sandbox_script(
            script,
            ghidra_api={"step": step_api},
            limits=SandboxLimits(timeout_seconds=10.0),
        )
    elapsed = time.monotonic() - t0
    # Give background threads a tiny moment to settle and verify they stopped immediately.
    time.sleep(0.08)
    with calls_lock:
        snapshot_after_abort = sibling_calls
    time.sleep(0.08)
    with calls_lock:
        snapshot_later = sibling_calls

    assert elapsed < 1.0, f"parallel() should abort quickly, took {elapsed:.3f}s"
    assert snapshot_after_abort == snapshot_later, (
        f"sibling loops kept running after cancellation: {snapshot_after_abort} -> {snapshot_later}"
    )
    assert snapshot_later < 40, f"sibling loops executed too many calls after cancel: {snapshot_later}"


def test_timeout_committed_writes_saf48_no_host_path_leak() -> None:
    def function_rename(program_id: str, address: str, new_name: str) -> dict[str, Any]:
        return {"ok": True}

    def slow_read(program_id: str) -> dict[str, Any]:
        time.sleep(0.1)
        return {"ok": True}

    with pytest.raises(SandboxTimeoutError) as exc_info:
        execute_sandbox_script(
            """
ghidra.function_rename(pid, "0x1000", new_name="/Users/secret/path")
ghidra.slow_read(pid)
""",
            ghidra_api={"function_rename": function_rename, "slow_read": slow_read},
            limits=SandboxLimits(timeout_seconds=0.04),
            program_id=_PID32,
        )
    exc = exc_info.value
    assert exc.partial_side_effects is True
    assert exc.retry_safe is False
    assert "/Users/secret/path" not in str(exc)
    assert "name" not in exc.committed_operations[0]
