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


def test_top_level_return_in_control_flow_and_bare_return() -> None:
    out_if = execute_sandbox_script(
        "result = 'stale'\nif True:\n    print('early')\n    return {'found': 42}\nresult = 'never'",
        ghidra_api={},
    )
    assert out_if["ok"] is True
    assert out_if["result"] == {"found": 42}
    assert out_if["logs"] == ["early"]

    out_loop = execute_sandbox_script(
        "for i in range(10):\n    if i == 3:\n        return i * 10\nresult = -1",
        ghidra_api={},
    )
    assert out_loop["result"] == 30

    out_bare = execute_sandbox_script("x = 1\nreturn\nx = 2", ghidra_api={})
    assert out_bare["result"] is None


def test_help_accepts_callable_proxies_and_namespaces() -> None:
    ghidra_api, triage_api, api_docs = _sample_apis()
    script = """
result = {
    "ghidra_fn": help(ghidra.decompile_function),
    "ghidra_str": help("ghidra.decompile_function"),
    "triage_fn": help(triage.evaluate),
    "triage_str": help("triage.evaluate"),
    "ghidra_ns": help(ghidra),
    "triage_ns": help(triage),
}
"""
    out = execute_sandbox_script(
        script,
        ghidra_api=ghidra_api,
        triage_api=triage_api,
        api_docs=api_docs,
    )
    assert out["result"]["ghidra_fn"] == out["result"]["ghidra_str"]
    assert out["result"]["ghidra_fn"] == api_docs["decompile_function"]
    assert out["result"]["triage_fn"] == out["result"]["triage_str"]
    assert out["result"]["triage_fn"] == api_docs["triage.evaluate"]
    assert out["result"]["ghidra_ns"] == [
        "ghidra.decompile_function",
        "ghidra.list_functions",
    ]
    assert out["result"]["triage_ns"] == ["triage.evaluate"]

    # Internals on proxy callables remain completely inaccessible.
    for blocked in (
        "ghidra.decompile_function.__doc__",
        "ghidra.decompile_function.name",
        "ghidra.decompile_function.fn",
    ):
        with pytest.raises(SandboxSecurityError):
            execute_sandbox_script(blocked, ghidra_api=ghidra_api, triage_api=triage_api)


def test_safe_dir_on_namespaces_dicts_and_values() -> None:
    ghidra_api, triage_api, _ = _sample_apis()
    ghidra_api["_private_helper"] = lambda: "secret"
    script = """
d = {"z": 1, "a": 2, "_hidden": 3, "__dunder__": 4, 99: 5}
result = {
    "ghidra": dir(ghidra),
    "triage": dir(triage),
    "dict_keys": dir(d),
    "bytes_methods": dir(bytes),
    "int_dir": dir(42),
    "top": dir(),
}
"""
    out = execute_sandbox_script(script, ghidra_api=ghidra_api, triage_api=triage_api)
    assert out["result"]["ghidra"] == ["decompile_function", "list_functions"]
    assert out["result"]["triage"] == ["evaluate"]
    assert out["result"]["dict_keys"] == ["a", "z"]
    assert "fromhex" in out["result"]["bytes_methods"]
    assert "decode" in out["result"]["bytes_methods"]
    assert "hex" in out["result"]["bytes_methods"]
    assert out["result"]["int_dir"] == ["to_bytes"]
    assert "ghidra" in out["result"]["top"]
    assert "dir" in out["result"]["top"]
    for group in out["result"].values():
        assert all(not name.startswith("_") for name in group)


def test_binary_and_hex_builtins_and_bytes_support() -> None:
    script = """
raw = bytes.fromhex("48656c6c6f20576f726c64")
raw2 = bytes_fromhex("de ad be ef")
built = bytes([65, 66, 67])
encoded = bytes("hi", "utf-8")
zeros = bytes(4)
q, r = divmod(17, 5)
result = {
    "chr_ord": [chr(65), ord("A"), ord(b"Z")],
    "divmod": [q, r],
    "repr": repr("a\\nb"),
    "hex_to_ascii_plain": hex_to_ascii("48656c6c6f"),
    "hex_to_ascii_prefix": hex_to_ascii("0x48656c6c6f20ff"),
    "hex": raw2.hex(),
    "decode_utf8": raw.decode("utf-8"),
    "decode_ascii_ignore": bytes.fromhex("41ff42").decode("ascii", errors="ignore"),
    "decode_latin1": bytes.fromhex("41ff").decode("latin-1"),
    "find": raw.find(b"World"),
    "startswith": raw.startswith(b"Hello"),
    "endswith": raw.endswith(b"World"),
    "index_slice": [raw[0], raw[6:11].decode("ascii")],
    "built": built.decode("ascii"),
    "encoded": encoded.hex(),
    "zeros": zeros.hex(),
    "is_bytes": isinstance(raw, bytes),
    "raw_json_safe": raw2,
}
"""
    out = execute_sandbox_script(script, ghidra_api={})
    assert out["ok"] is True
    assert out["result"]["chr_ord"] == ["A", 65, 90]
    assert out["result"]["divmod"] == [3, 2]
    assert out["result"]["repr"] == "'a\\nb'"
    assert out["result"]["hex_to_ascii_plain"] == "Hello"
    assert out["result"]["hex_to_ascii_prefix"] == "Hello \ufffd"
    assert out["result"]["hex"] == "deadbeef"
    assert out["result"]["decode_utf8"] == "Hello World"
    assert out["result"]["decode_ascii_ignore"] == "AB"
    assert out["result"]["decode_latin1"] == "A\u00ff"
    assert out["result"]["find"] == 6
    assert out["result"]["startswith"] is True
    assert out["result"]["endswith"] is True
    assert out["result"]["index_slice"] == [72, "World"]
    assert out["result"]["built"] == "ABC"
    assert out["result"]["encoded"] == "6869"
    assert out["result"]["zeros"] == "00000000"
    assert out["result"]["is_bytes"] is True
    assert isinstance(out["result"]["raw_json_safe"], str)
    json.dumps(out)


def test_bytes_and_repr_security_and_memory_caps() -> None:
    with pytest.raises(SandboxError, match="String length"):
        execute_sandbox_script("bytes(1000000)", ghidra_api={})

    with pytest.raises(SandboxError, match="String length"):
        execute_sandbox_script('bytes.fromhex("41" * 100000)', ghidra_api={})

    with pytest.raises(SandboxError, match="String length"):
        execute_sandbox_script('repr("\\x00" * 50000)', ghidra_api={})

    with pytest.raises(SandboxSecurityError, match="Encoding"):
        execute_sandbox_script('b"abc".decode("utf-7")', ghidra_api={})

    with pytest.raises(SandboxSecurityError, match="Error handler"):
        execute_sandbox_script('b"abc".decode("utf-8", errors="namereplace")', ghidra_api={})

    with pytest.raises(SandboxSecurityError):
        execute_sandbox_script("bytes.__class__", ghidra_api={})


def test_standard_exception_types_in_except_and_forbidden_catches() -> None:
    script = """
caught = []
try:
    int("not-an-int")
except ValueError:
    caught.append("ValueError")

for kind in ("key", "name", "type", "index", "zero"):
    try:
        if kind == "key":
            _ = {}["missing"]
        elif kind == "name":
            _ = undefined_var
        elif kind == "type":
            _ = 1 + "a"
        elif kind == "index":
            _ = [1][5]
        elif kind == "zero":
            _ = 1 // 0
    except (KeyError, TypeError, NameError, IndexError, RuntimeError, ZeroDivisionError, AttributeError):
        caught.append(kind)
result = caught
"""
    out = execute_sandbox_script(script, ghidra_api={})
    assert out["result"] == ["ValueError", "key", "name", "type", "index", "zero"]

    for forbidden in ("BaseException", "SandboxError", "SandboxSecurityError", "SandboxTimeoutError"):
        with pytest.raises(SandboxSecurityError):
            execute_sandbox_script(
                f"try:\n    x = 1\nexcept {forbidden}:\n    pass",
                ghidra_api={},
            )


def test_default_max_steps_is_250000_and_error_includes_steps_and_max_steps() -> None:
    assert SandboxLimits().max_steps == 250_000

    with pytest.raises(SandboxError) as exc_info:
        execute_sandbox_script(
            "while True:\n    pass",
            ghidra_api={},
            limits=SandboxLimits(max_steps=120, timeout_seconds=5.0),
        )
    msg = str(exc_info.value)
    assert "steps=" in msg
    assert "max_steps=120" in msg


def test_int_from_bytes_and_to_bytes_with_length_cap() -> None:
    out = execute_sandbox_script(
        """
raw = bytes.fromhex("78563412")
val_le = int.from_bytes(raw, "little")
val_be = int.from_bytes(raw, "big")
neg = int.from_bytes(bytes.fromhex("feff"), "little", signed=True)
back = val_le.to_bytes(4, "little").hex()
result = {"le": val_le, "be": val_be, "neg": neg, "back": back}
""",
        ghidra_api={},
    )
    assert out["result"] == {
        "le": 0x12345678,
        "be": 0x78563412,
        "neg": -2,
        "back": "78563412",
    }

    with pytest.raises(SandboxError, match="exceeds maximum allowed"):
        execute_sandbox_script("(1).to_bytes(64, 'big')", ghidra_api={})

    with pytest.raises(SandboxError, match="exceeds maximum allowed"):
        execute_sandbox_script("int.from_bytes(bytes(33), 'big')", ghidra_api={})


def test_parallel_enforces_sandbox_deadline_without_blocking_on_slow_workers() -> None:
    import threading

    unblock = threading.Event()

    def slow_api(x: int) -> int:
        unblock.wait(5.0)
        return x

    start = time.monotonic()
    try:
        with pytest.raises(SandboxTimeoutError, match="timeout_seconds"):
            execute_sandbox_script(
                "result = parallel(ghidra.slow, [1, 2, 3], max_workers=3)",
                ghidra_api={"slow": slow_api},
                limits=SandboxLimits(timeout_seconds=0.12),
            )
        elapsed = time.monotonic() - start
        # Must abort near the 0.12s deadline instead of waiting 5s for ThreadPoolExecutor.shutdown(wait=True).
        assert elapsed < 1.0, f"parallel() blocked past deadline: {elapsed:.3f}s"
    finally:
        unblock.set()


def test_safe_type_and_json_namespace() -> None:
    script = """
checks = [
    type(1) is int,
    type(True) is bool,
    type(1.5) is float,
    type("hi") is str,
    type(b"hi") is bytes,
    type([]) is list,
    type({}) is dict,
    type(set()) is set,
    type((1,)) is tuple,
    type(None) is type(None),
    type(None) != dict,
    isinstance(42, type(1)),
]
parsed = json.loads('{"a": [1, 2]}')
dumped = json.dumps({"b": 2, "a": 1}, sort_keys=True)
result = {
    "checks": checks,
    "parsed": parsed,
    "dumped": dumped,
    "json_dir": dir(json),
}
"""
    out = execute_sandbox_script(script, ghidra_api={})
    assert out["ok"] is True
    assert all(out["result"]["checks"])
    assert out["result"]["parsed"] == {"a": [1, 2]}
    assert out["result"]["dumped"] == '{"a": 1, "b": 2}'
    assert out["result"]["json_dir"] == ["dumps", "loads"]

    # 3-arg dynamic class creation must be rejected as a security error.
    with pytest.raises(SandboxSecurityError, match="3-argument type"):
        execute_sandbox_script('type("Evil", (), {})', ghidra_api={})

    # Attribute mutation on json namespace must remain forbidden.
    with pytest.raises(SandboxSecurityError):
        execute_sandbox_script("json.loads = 1", ghidra_api={})


def test_allowed_safe_imports_and_dunder_import() -> None:
    ghidra_api, _, _ = _sample_apis()
    script = """
import json
import json as j
import re
import math
import struct
import base64
import zlib
import ghidra
import ghidra as g
from collections import Counter, defaultdict, OrderedDict, deque
from itertools import islice, chain, groupby
from functools import reduce, partial

parsed = json.loads('{"x": 1}')
dumped = j.dumps(parsed)
m = re.search(r"0x([0-9a-f]+)", "addr=0xdeadbeef", re.IGNORECASE)
rx = re.compile(r"\\d+")
nums = rx.findall("a1 b22 c333")
sq = math.isqrt(144)
packed = struct.pack("<IH", 0x12345678, 0xABCD)
unpacked = list(struct.unpack("<IH", packed))
b64 = base64.b64encode(b"hello").decode("ascii")
b64_back = base64.b64decode(b64).decode("ascii")
comp = zlib.compress(b"ghidra" * 5)
decomp = zlib.decompress(comp).decode("ascii")

cnt = Counter(["a", "b", "a", "c", "a"])
dd = defaultdict(list)
dd["k"].append(42)
od = OrderedDict([("first", 1), ("second", 2)])
dq = deque([1, 2, 3], maxlen=3)
dq.append(4)

chained = list(islice(chain([1, 2], [3, 4, 5]), 4))
reduced = reduce(lambda a, b: a + b, [1, 2, 3, 4])
add10 = partial(lambda x, y: x + y, 10)
dyn_math = __import__("math")

funcs_a = ghidra.list_functions()
funcs_b = g.list_functions()

result = {
    "parsed": parsed,
    "dumped": dumped,
    "re_group1": m.group(1),
    "re_nums": nums,
    "sq": sq,
    "unpacked": unpacked,
    "b64": b64,
    "b64_back": b64_back,
    "decomp": decomp,
    "most_common": cnt.most_common(1),
    "dd": dd,
    "od": od,
    "dq": dq,
    "chained": chained,
    "reduced": reduced,
    "add10": add10(5),
    "dyn_floor": dyn_math.floor(3.9),
    "func_count_match": len(funcs_a) == len(funcs_b) == 6,
}
"""
    out = execute_sandbox_script(script, ghidra_api=ghidra_api)
    assert out["ok"] is True
    assert out["result"]["parsed"] == {"x": 1}
    assert out["result"]["dumped"] == '{"x": 1}'
    assert out["result"]["re_group1"] == "deadbeef"
    assert out["result"]["re_nums"] == ["1", "22", "333"]
    assert out["result"]["sq"] == 12
    assert out["result"]["unpacked"] == [0x12345678, 0xABCD]
    assert out["result"]["b64"] == "aGVsbG8="
    assert out["result"]["b64_back"] == "hello"
    assert out["result"]["decomp"] == "ghidra" * 5
    assert out["result"]["most_common"] == [["a", 3]]
    assert out["result"]["dd"] == {"k": [42]}
    assert out["result"]["od"] == {"first": 1, "second": 2}
    assert out["result"]["dq"] == [2, 3, 4]
    assert out["result"]["chained"] == [1, 2, 3, 4]
    assert out["result"]["reduced"] == 10
    assert out["result"]["add10"] == 15
    assert out["result"]["dyn_floor"] == 3
    assert out["result"]["func_count_match"] is True
    json.dumps(out)


def test_from_ghidra_import_works() -> None:
    ghidra_api, _, _ = _sample_apis()
    out = execute_sandbox_script(
        'from ghidra import decompile_function, decompile\n'
        'result = [decompile_function("0x2000")["address"], decompile("0x3000")["address"]]',
        ghidra_api=ghidra_api,
    )
    assert out["ok"] is True
    assert out["result"] == ["0x2000", "0x3000"]


@pytest.mark.parametrize(
    "blocked_code",
    [
        "import os",
        "import sys",
        "import subprocess",
        "import socket",
        "import pathlib",
        "import ctypes",
        "import importlib",
        "import builtins",
        "import io",
        "from os import path",
        "from subprocess import Popen",
        "from pathlib import Path",
        "from builtins import eval",
        "import json.decoder",
        "from . import json",
        "from json import *",
        "from json import __class__",
        "import json as __evil__",
        '__import__("os")',
        '__import__("subprocess")',
        '__import__("sys")',
        '__import__("socket")',
        '__import__("pathlib")',
        '__import__("ctypes")',
        '__import__("importlib")',
        '__import__("builtins")',
        '__import__("io")',
        '__import__("json", level=1)',
        "__import__ = 1",
        "import re\nre.__class__",
        'import re\nre.search("(a+)+$", "a" * 28 + "!")',
    ],
)
def test_unsafe_imports_and_import_escapes_are_blocked(blocked_code: str) -> None:
    with pytest.raises(SandboxSecurityError):
        execute_sandbox_script(blocked_code, ghidra_api={})


def test_safe_module_resource_limits_enforced() -> None:
    # Zip bomb protection on zlib.decompress
    import zlib as _zlib

    bomb = _zlib.compress(b"A" * 200_000)
    with pytest.raises(SandboxError, match="Decompressed zlib output exceeds"):
        execute_sandbox_script(
            f"import zlib\nzlib.decompress(bytes.fromhex({bomb.hex()!r}))",
            ghidra_api={},
            limits=SandboxLimits(max_output_chars=1_000, max_collection_items=1_000),
        )

    # Struct pack size bomb protection
    with pytest.raises(SandboxError, match="String length"):
        execute_sandbox_script(
            'import struct\nstruct.pack("1000000s", b"a")',
            ghidra_api={},
        )

    # math.factorial DoS protection
    with pytest.raises(SandboxError, match="outside allowed range"):
        execute_sandbox_script("import math\nmath.factorial(5000)", ghidra_api={})


def test_ghidra_kwarg_alias_translation() -> None:
    calls: list[tuple[str, dict[str, Any]]] = []

    def objc_classes(
        program_id: str,
        contains: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        payload = {"program_id": program_id, "contains": contains, "limit": limit, "offset": offset}
        calls.append(("objc_classes", payload))
        return payload

    def references_list(
        program_id: str,
        address: str,
        direction: str = "both",
        limit: int = 100,
    ) -> dict[str, Any]:
        payload = {
            "program_id": program_id,
            "address": address,
            "direction": direction,
            "limit": limit,
        }
        calls.append(("references_list", payload))
        return payload

    def memory_read(
        program_id: str,
        address: str,
        length: int = 64,
    ) -> dict[str, Any]:
        payload = {"program_id": program_id, "address": address, "length": length}
        calls.append(("memory_read", payload))
        return payload

    def custom_query_fn(program_id: str, query: str, contains: str = "") -> dict[str, Any]:
        return {"program_id": program_id, "query": query, "contains": contains}

    ghidra_api = {
        "objc_classes": objc_classes,
        "references_list": references_list,
        "memory_read": memory_read,
        "custom_query_fn": custom_query_fn,
    }

    script = """
r1 = ghidra.objc_classes("p1", query="Auth", count=15)
r2 = ghidra.references_list("p1", target="0x401000", count=5)
r3 = ghidra.memory_read("p1", start_address="0x402000", length=32)
# Canonical params still work directly without interference
r4 = ghidra.objc_classes("p1", contains="Net", limit=20)
# If the tool itself accepts 'query', it is NOT rewritten to 'contains'
r5 = ghidra.custom_query_fn("p1", query="keep-me")
result = {"r1": r1, "r2": r2, "r3": r3, "r4": r4, "r5": r5}
"""
    out = execute_sandbox_script(script, ghidra_api=ghidra_api)
    assert out["ok"] is True
    assert out["result"]["r1"] == {
        "program_id": "p1",
        "contains": "Auth",
        "limit": 15,
        "offset": 0,
    }
    assert out["result"]["r2"] == {
        "program_id": "p1",
        "address": "0x401000",
        "direction": "both",
        "limit": 5,
    }
    assert out["result"]["r3"] == {
        "program_id": "p1",
        "address": "0x402000",
        "length": 32,
    }
    assert out["result"]["r4"] == {
        "program_id": "p1",
        "contains": "Net",
        "limit": 20,
        "offset": 0,
    }
    assert out["result"]["r5"] == {
        "program_id": "p1",
        "query": "keep-me",
        "contains": "",
    }


def test_ghidra_kwarg_alias_translation_via_facade_varargs_proxy() -> None:
    """Verify alias translation also works for facade.py's (*args, **kw) proxy callables."""
    seen: list[dict[str, Any]] = []

    def _proxy(*args: Any, **kw: Any) -> dict[str, Any]:
        payload = {"args": list(args), "kw": dict(kw)}
        seen.append(payload)
        return payload

    api_docs = {
        "objc_classes": "ghidra.objc_classes(program_id: str, contains: str | None = None, limit: int = 100) — list ObjC classes",
        "references_list": "ghidra.references_list(program_id: str, address: str, limit: int = 100) — list xrefs",
    }
    out = execute_sandbox_script(
        'r1 = ghidra.objc_classes("p1", query="Crypto", count=10)\n'
        'r2 = ghidra.references_list("p1", target="0x1000")\n'
        'result = [r1, r2]',
        ghidra_api={"objc_classes": _proxy, "references_list": _proxy},
        api_docs=api_docs,
    )
    assert out["ok"] is True
    assert out["result"][0] == {"args": ["p1"], "kw": {"contains": "Crypto", "limit": 10}}
    assert out["result"][1] == {"args": ["p1"], "kw": {"address": "0x1000"}}


def test_ghidra_facade_convenience_aliases() -> None:
    def memory_search(
        program_id: str, hex_pattern: str, max_results: int = 50
    ) -> dict[str, Any]:
        return {"tool": "memory_search", "program_id": program_id, "hex_pattern": hex_pattern, "max_results": max_results}

    def decompile_function(program_id: str, address: str) -> dict[str, Any]:
        return {"tool": "decompile_function", "program_id": program_id, "address": address}

    def functions_list(
        program_id: str, contains: str | None = None, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        return {"tool": "functions_list", "program_id": program_id, "contains": contains, "limit": limit, "offset": offset}

    def strings_list(
        program_id: str, contains: str | None = None, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        return {"tool": "strings_list", "program_id": program_id, "contains": contains, "limit": limit}

    def symbols_list(
        program_id: str, contains: str | None = None, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        return {"tool": "symbols_list", "program_id": program_id, "contains": contains, "limit": limit}

    def objc_classes(
        program_id: str, contains: str | None = None, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        return {"tool": "objc_classes", "program_id": program_id, "contains": contains, "limit": limit}

    def swift_types(
        program_id: str, contains: str | None = None, limit: int = 50, offset: int = 0
    ) -> dict[str, Any]:
        return {"tool": "swift_types", "program_id": program_id, "contains": contains, "limit": limit}

    def imports_exports_list(
        program_id: str,
        kind: str = "imports",
        contains: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        return {"tool": "imports_exports_list", "program_id": program_id, "kind": kind, "contains": contains, "limit": limit}

    ghidra_api = {
        "memory_search": memory_search,
        "decompile_function": decompile_function,
        "functions_list": functions_list,
        "strings_list": strings_list,
        "symbols_list": symbols_list,
        "objc_classes": objc_classes,
        "swift_types": swift_types,
        "imports_exports_list": imports_exports_list,
    }

    script = """
result = {
    "search_memory": ghidra.search_memory("p1", hex_pattern="deadbeef", max_results=5),
    "decompile_pos": ghidra.decompile("p1", "0x1000"),
    "decompile_target": ghidra.decompile("p1", target="0x2000"),
    "s_funcs": ghidra.search("p1", kind="functions", query="aes", limit=10),
    "s_strings": ghidra.search("p1", kind="strings", query="token"),
    "s_symbols": ghidra.search("p1", kind="symbols", query="init"),
    "s_objc": ghidra.search("p1", kind="objc_classes", query="Login"),
    "s_swift": ghidra.search("p1", kind="swift_types", query="Session"),
    "s_imports": ghidra.search("p1", kind="imports", query="SSL"),
    "s_exports": ghidra.search("p1", kind="exports", query="Main"),
}
"""
    out = execute_sandbox_script(script, ghidra_api=ghidra_api)
    assert out["ok"] is True
    res = out["result"]
    assert res["search_memory"] == {
        "tool": "memory_search",
        "program_id": "p1",
        "hex_pattern": "deadbeef",
        "max_results": 5,
    }
    assert res["decompile_pos"] == {
        "tool": "decompile_function",
        "program_id": "p1",
        "address": "0x1000",
    }
    assert res["decompile_target"] == {
        "tool": "decompile_function",
        "program_id": "p1",
        "address": "0x2000",
    }
    assert res["s_funcs"] == {
        "tool": "functions_list",
        "program_id": "p1",
        "contains": "aes",
        "limit": 10,
        "offset": 0,
    }
    assert res["s_strings"] == {
        "tool": "strings_list",
        "program_id": "p1",
        "contains": "token",
        "limit": 50,
    }
    assert res["s_symbols"] == {
        "tool": "symbols_list",
        "program_id": "p1",
        "contains": "init",
        "limit": 50,
    }
    assert res["s_objc"] == {
        "tool": "objc_classes",
        "program_id": "p1",
        "contains": "Login",
        "limit": 50,
    }
    assert res["s_swift"] == {
        "tool": "swift_types",
        "program_id": "p1",
        "contains": "Session",
        "limit": 50,
    }
    assert res["s_imports"] == {
        "tool": "imports_exports_list",
        "program_id": "p1",
        "kind": "imports",
        "contains": "SSL",
        "limit": 50,
    }
    assert res["s_exports"] == {
        "tool": "imports_exports_list",
        "program_id": "p1",
        "kind": "exports",
        "contains": "Main",
        "limit": 50,
    }

    with pytest.raises(SandboxError, match="Unknown ghidra.search kind"):
        execute_sandbox_script(
            'ghidra.search("p1", kind="nonexistent")',
            ghidra_api=ghidra_api,
        )



