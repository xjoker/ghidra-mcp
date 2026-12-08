"""Tests for the zero-escape AST whitelist sandbox (`ghidra_mcp.code_sandbox`)."""

from __future__ import annotations

import json
import time
import tracemalloc
from typing import Any

import pytest

from ghidra_mcp.code_sandbox import (
    SandboxError,
    SandboxLimits,
    SandboxSecurityError,
    SandboxTimeoutError,
    execute_sandbox_script,
)


def _sample_apis() -> tuple[dict[str, Any], dict[str, Any], dict[str, str]]:
    functions = [
        {"name": "sub_1000", "address": "0x1000", "size": 40},
        {"name": "crypto_aes_encrypt", "address": "0x2000", "size": 320},
        {"name": "net_send_beacon", "address": "0x3000", "size": 210},
        {"name": "init_logging", "address": "0x4000", "size": 60},
        {"name": "auth_verify_token", "address": "0x5000", "size": 190},
        {"name": "crypto_sha256_update", "address": "0x6000", "size": 280},
    ]
    decomp_map = {
        "0x2000": "void crypto_aes_encrypt() { AES_set_encrypt_key(); }",
        "0x3000": "void net_send_beacon() { socket(); connect(); send(); }",
        "0x5000": "int auth_verify_token() { strcmp(tok, secret); }",
        "0x6000": "void crypto_sha256_update() { SHA256_Update(); }",
    }

    def list_functions() -> list[dict[str, Any]]:
        return list(functions)

    def decompile_function(address: str) -> dict[str, Any]:
        if address not in decomp_map:
            raise RuntimeError(f"decompile failed for {address}")
        return {"address": address, "c_code": decomp_map[address]}

    def evaluate(item: dict[str, Any]) -> dict[str, Any]:
        code = item.get("c_code", "")
        score = 0
        if "AES" in code or "SHA256" in code:
            score += 80
        if "socket" in code:
            score += 95
        if "secret" in code:
            score += 70
        return {"address": item["address"], "score": score}

    ghidra_api = {
        "list_functions": list_functions,
        "decompile_function": decompile_function,
    }
    triage_api = {
        "evaluate": evaluate,
    }
    api_docs = {
        "decompile_function": "decompile_function(address: str) -> dict with c_code",
        "list_functions": "list_functions() -> list of function metadata dicts",
        "triage.evaluate": "evaluate(item: dict) -> triage score dict",
    }
    return ghidra_api, triage_api, api_docs


def test_multistep_pipeline_parallel_decompile_and_triage() -> None:
    ghidra_api, triage_api, api_docs = _sample_apis()
    script = """
funcs = ghidra.list_functions()
candidates = [f for f in funcs if f["size"] >= 150]
print("candidates:", len(candidates))

decompiled = parallel(lambda f: ghidra.decompile_function(f["address"]), candidates, max_workers=4)
scored = [triage.evaluate(d) for d in decompiled]
scored.sort(key=lambda item: item["score"], reverse=True)
result = scored[:3]
"""
    out = execute_sandbox_script(
        script,
        ghidra_api=ghidra_api,
        triage_api=triage_api,
        api_docs=api_docs,
        parallel_workers=4,
    )

    assert out["ok"] is True
    assert out["truncated"] is False
    assert out["steps"] > 0
    assert isinstance(out["elapsed_ms"], float)
    assert out["logs"] == ["candidates: 4"]
    assert len(out["result"]) == 3
    assert [item["address"] for item in out["result"]] == ["0x3000", "0x2000", "0x6000"]
    assert [item["score"] for item in out["result"]] == [95, 80, 80]
    # Verify output is strictly JSON-serializable.
    json.dumps(out)


def test_help_listing_and_lookup() -> None:
    ghidra_api, triage_api, api_docs = _sample_apis()

    out_all = execute_sandbox_script(
        "help()",
        ghidra_api=ghidra_api,
        triage_api=triage_api,
        api_docs=api_docs,
    )
    assert out_all["ok"] is True
    assert out_all["result"] == [
        "ghidra.decompile_function",
        "ghidra.list_functions",
        "triage.evaluate",
    ]

    out_doc = execute_sandbox_script(
        'result = [help("decompile_function"), help("ghidra.decompile_function"), '
        'help("triage.evaluate"), help("missing_fn")]',
        ghidra_api=ghidra_api,
        triage_api=triage_api,
        api_docs=api_docs,
    )
    assert out_doc["result"][0] == api_docs["decompile_function"]
    assert out_doc["result"][1] == api_docs["decompile_function"]
    assert out_doc["result"][2] == api_docs["triage.evaluate"]
    assert "No documentation found" in out_doc["result"][3]


def test_top_level_return_and_last_expr() -> None:
    out_expr = execute_sandbox_script("x = 21\nx * 2", ghidra_api={})
    assert out_expr["result"] == 42

    out_ret = execute_sandbox_script("x = 10\nreturn x + 5\nresult = 999", ghidra_api={})
    assert out_ret["result"] == 15


def test_def_functions_closures_and_recursion_limit() -> None:
    script = """
def make_adder(base, step=1):
    def add(n, *extra):
        total = base + n * step
        for e in extra:
            total += e
        return total
    return add

adder = make_adder(10, step=2)

def fib(n):
    if n <= 1:
        return n
    return fib(n - 1) + fib(n - 2)

result = {"added": adder(3, 1, 2), "fib7": fib(7)}
"""
    out = execute_sandbox_script(script, ghidra_api={})
    assert out["result"] == {"added": 19, "fib7": 13}

    deep_recursion = """
def recurse(n):
    return recurse(n + 1)
recurse(0)
"""
    with pytest.raises(SandboxError, match="recursion depth"):
        execute_sandbox_script(deep_recursion, ghidra_api={})


def test_try_except_handles_api_failure_in_loop() -> None:
    ghidra_api, _, _ = _sample_apis()
    script = """
addrs = ["0x2000", "0x9999", "0x3000"]
out = []
for addr in addrs:
    try:
        out.append(ghidra.decompile_function(addr))
    except Exception as err:
        out.append({"address": addr, "error": str(err)})
result = out
"""
    res = execute_sandbox_script(script, ghidra_api=ghidra_api)
    assert res["result"][0]["address"] == "0x2000"
    assert "decompile failed for 0x9999" in res["result"][1]["error"]
    assert res["result"][2]["address"] == "0x3000"


def test_parallel_ignore_errors_and_order_preservation() -> None:
    ghidra_api, _, _ = _sample_apis()
    script_ignore = """
addrs = ["0x2000", "0xdead", "0x3000"]
result = parallel(ghidra.decompile_function, addrs, max_workers=3, ignore_errors=True)
"""
    res = execute_sandbox_script(script_ignore, ghidra_api=ghidra_api)
    assert res["result"][0]["address"] == "0x2000"
    assert "error" in res["result"][1]
    assert res["result"][2]["address"] == "0x3000"

    script_raise = """
addrs = ["0x2000", "0xdead"]
result = parallel(ghidra.decompile_function, addrs, ignore_errors=False)
"""
    with pytest.raises(RuntimeError, match="decompile failed"):
        execute_sandbox_script(script_raise, ghidra_api=ghidra_api)


def test_builtins_regex_json_isinstance_comprehensions_and_fstrings() -> None:
    script = """
items: list = [1, 2, 3, 4, 5]
first, *middle, last = items
m = re_search(r"addr=(0x[0-9a-f]+)", "hit addr=0x401000 end")
all_hex = re_findall(r"0x[0-9a-f]+", "0x10 and 0x20")
cleaned = re_sub(r"\\s+", "_", "hello   world")
parsed = json_loads('{"k": [1, 2]}')
dumped = json_dumps({"a": 1, "b": 2}, sort_keys=True)
has_big = any(x > 3 for x in items)
squares = {x: x * x for x in range(1, 4)}
unique = {x % 2 for x in items}
label = f"first={first} last={last} hex={255:04x}"
checks = [
    isinstance(items, list),
    isinstance(first, (int, float)),
    isinstance(cleaned, str),
    isinstance(parsed, dict),
]
emit({"tag": "done", "count": len(middle)})
result = {
    "match": m["groups"][0],
    "all_hex": all_hex,
    "cleaned": cleaned,
    "parsed": parsed,
    "dumped": dumped,
    "has_big": has_big,
    "squares": squares,
    "unique": unique,
    "label": label,
    "checks": checks,
}
"""
    out = execute_sandbox_script(script, ghidra_api={})
    assert out["result"]["match"] == "0x401000"
    assert out["result"]["all_hex"] == ["0x10", "0x20"]
    assert out["result"]["cleaned"] == "hello_world"
    assert out["result"]["parsed"] == {"k": [1, 2]}
    assert out["result"]["dumped"] == '{"a": 1, "b": 2}'
    assert out["result"]["has_big"] is True
    assert out["result"]["squares"] == {"1": 1, "2": 4, "3": 9}
    assert out["result"]["unique"] == [0, 1]
    assert out["result"]["label"] == "first=1 last=5 hex=00ff"
    assert out["result"]["checks"] == [True, True, True, True]
    assert out["logs"] == ['{"tag": "done", "count": 3}']


def test_output_truncation_cap() -> None:
    script = """
for i in range(20):
    print("0123456789")
result = "ok"
"""
    out = execute_sandbox_script(
        script,
        ghidra_api={},
        limits=SandboxLimits(max_output_chars=25),
    )
    assert out["ok"] is True
    assert out["truncated"] is True
    assert sum(len(line) for line in out["logs"]) == 25


@pytest.mark.parametrize(
    "malicious_code",
    [
        "import os",
        "from os import system",
        '__import__("os")',
        "().__class__.__base__.__subclasses__()",
        "ghidra.__dict__",
        "triage.__class__",
        "(lambda: 1).__globals__",
        "(lambda: 1).__code__",
        "class Escape: pass",
        "global x",
        "def f():\n    x = 1\n    def g():\n        nonlocal x\n        x = 2",
        "with ghidra:\n    pass",
        "x = 1\ndel x",
        'raise RuntimeError("boom")',
        "async def f():\n    return 1",
        "def f():\n    yield 1",
        '"{0.__class__}".format(1)',
        "ghidra.hack = 1",
        "def dec(f):\n    return f\n@dec\ndef g():\n    return 1",
        "isinstance(1, ghidra)",
        "isinstance(1, parallel)",
    ],
)
def test_security_escapes_are_rejected(malicious_code: str) -> None:
    with pytest.raises(SandboxSecurityError):
        execute_sandbox_script(malicious_code, ghidra_api={"ping": lambda: "pong"})


def test_raw_python_callable_returned_by_api_cannot_be_invoked() -> None:
    def leak() -> Any:
        return eval  # noqa: S307 - intentionally testing sandbox blocks calling raw callables

    with pytest.raises(SandboxSecurityError):
        execute_sandbox_script('f = ghidra.leak()\nf("1+1")', ghidra_api={"leak": leak})


def test_infinite_loop_hits_max_steps() -> None:
    with pytest.raises(SandboxError, match="max_steps"):
        execute_sandbox_script(
            "while True:\n    pass",
            ghidra_api={},
            limits=SandboxLimits(max_steps=500, timeout_seconds=5.0),
        )


def test_try_except_cannot_swallow_max_steps_or_security_error() -> None:
    with pytest.raises(SandboxError, match="max_steps"):
        execute_sandbox_script(
            "try:\n    while True:\n        pass\nexcept Exception:\n    result = 'escaped'",
            ghidra_api={},
            limits=SandboxLimits(max_steps=300),
        )


def test_timeout_seconds_is_enforced() -> None:
    def slow_api() -> str:
        time.sleep(0.05)
        return "ok"

    with pytest.raises(SandboxTimeoutError, match="timeout_seconds"):
        execute_sandbox_script(
            "for i in range(10):\n    ghidra.slow()",
            ghidra_api={"slow": slow_api},
            limits=SandboxLimits(max_steps=50_000, timeout_seconds=0.08),
        )


def test_huge_collection_multiplication_hits_max_collection_items() -> None:
    with pytest.raises(SandboxError, match="max_collection_items"):
        execute_sandbox_script(
            "x = [0] * 1000",
            ghidra_api={},
            limits=SandboxLimits(max_collection_items=500),
        )


def test_integer_power_bomb_is_blocked() -> None:
    with pytest.raises(SandboxError, match="Exponent|bit limit"):
        execute_sandbox_script("x = (2 ** 1000) ** 1000", ghidra_api={})


def test_circular_reference_result_is_json_safe() -> None:
    out = execute_sandbox_script("a = [1]\na.append(a)\nresult = a", ghidra_api={})
    assert out["ok"] is True
    assert out["result"] == [1, "<circular reference>"]
    json.dumps(out)


def test_re_sub_expansion_bomb_aborts_incrementally_with_low_memory() -> None:
    script = 's = "a" * 20000\nr = "b" * 1000\nresult = re_sub("a", r, s)'
    tracemalloc.start()
    try:
        start = time.monotonic()
        with pytest.raises(SandboxError, match="String length"):
            execute_sandbox_script(
                script,
                ghidra_api={},
                limits=SandboxLimits(timeout_seconds=2.0),
            )
        elapsed_ms = (time.monotonic() - start) * 1000.0
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert elapsed_ms < 200.0
    assert peak_bytes < 2 * 1024 * 1024


def test_catastrophic_regex_redos_is_rejected_immediately() -> None:
    start = time.monotonic()
    with pytest.raises(SandboxSecurityError, match="catastrophic regex"):
        execute_sandbox_script(
            'result = re_search("(a+)+$", "a" * 28 + "!")',
            ghidra_api={},
            limits=SandboxLimits(timeout_seconds=2.0),
        )
    elapsed_ms = (time.monotonic() - start) * 1000.0
    assert elapsed_ms < 50.0


@pytest.mark.parametrize(
    "pattern",
    [
        "(a+)+$",
        "(a|a)+",
        "(.*a){20}",
        "(a|ab)+",
        "([a-z]+)*",
        "(a+b)+",
        "(a|.)+",
    ],
)
def test_catastrophic_regex_patterns_blocked_across_re_helpers(pattern: str) -> None:
    for call in (
        f"re_search({pattern!r}, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaa!')",
        f"re_findall({pattern!r}, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaa!')",
        f"re_sub({pattern!r}, 'x', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaa!')",
    ):
        with pytest.raises(SandboxSecurityError, match="catastrophic regex"):
            execute_sandbox_script(call, ghidra_api={})


def test_re_sub_backreferences_count_and_safe_regexes() -> None:
    script = r"""
swapped = re_sub(r"(\w+)=(\d+)", r"\2:\1", "a=1 b=2")
named_once = re_sub(r"(?P<k>\w+)=(?P<v>\d+)", r"\g<v>:\g<k>", "a=1 b=2", count=1)
alt = re_search(r"(?:foo|bar)+", "foobar")
opt = re_search(r"(?:0x[0-9a-f]+)?", "0xdeadbeef")
result = {
    "swapped": swapped,
    "named_once": named_once,
    "alt": alt["match"],
    "opt": opt["match"],
}
"""
    out = execute_sandbox_script(script, ghidra_api={})
    assert out["ok"] is True
    assert out["result"] == {
        "swapped": "1:a 2:b",
        "named_once": "1:a b=2",
        "alt": "foobar",
        "opt": "0xdeadbeef",
    }


def test_regex_input_length_cap_enforced() -> None:
    script = 's = "a" * 70000\nresult = re_search("a", s)'
    with pytest.raises(SandboxError, match="Regex input length"):
        execute_sandbox_script(script, ghidra_api={})


def test_final_timeout_check_prevents_ok_true_after_slow_last_call() -> None:
    def slow_once() -> str:
        time.sleep(0.08)
        return "late"

    with pytest.raises(SandboxTimeoutError, match="timeout_seconds"):
        execute_sandbox_script(
            "result = ghidra.slow_once()",
            ghidra_api={"slow_once": slow_once},
            limits=SandboxLimits(timeout_seconds=0.04),
        )
