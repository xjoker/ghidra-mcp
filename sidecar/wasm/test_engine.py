"""Unit & UDS integration tests for sidecar/wasm (engine.py + worker.py)."""

from __future__ import annotations

import base64
import http.client
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

# Ensure sibling imports work regardless of invocation directory
_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import engine  # noqa: E402
import worker  # noqa: E402

DIAGNOSTIC_WASM_PATH = Path(
    "/Users/xjoker/Developer/Repos/firefox-analysis-platform/bench/public/v1/public/wasm/W0/diagnostic/target.wasm"
)
W2_DIAGNOSTIC_WASM_PATH = Path(
    "/Users/xjoker/Developer/Repos/firefox-analysis-platform/bench/public/v1/public/wasm/W2/diagnostic/target.wasm"
)


# ---------------------------------------------------------------------------
# Pure-Python WASM Binary Builder Helpers (for self-contained tests)
# ---------------------------------------------------------------------------


def _uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _sleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if (n == 0 and (b & 0x40) == 0) or (n == -1 and (b & 0x40) != 0):
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def _wstr(s: str) -> bytes:
    raw = s.encode("utf-8")
    return _uleb(len(raw)) + raw


def _vec(items: list[bytes]) -> bytes:
    return _uleb(len(items)) + b"".join(items)


def _sec(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + _uleb(len(payload)) + payload


def _build_rich_wasm() -> bytes:
    """Build a valid multi-feature WASM module covering all static & dynamic tests.

    Functions:
      0 (import): env.host_bias(i32) -> i32
      1 (export 'add_with_bias'): (a: i32, b: i32) -> env.host_bias(a) + b
      2 (export 'xor_copy'): (in_ptr: i32, out_ptr: i32, len: i32) -> checksum of XOR 0x5A bytes
      3 (export 'indirect_call'): (table_idx: i32, val: i32) -> call_indirect(type 0)(val)
      4 (export 'spin_forever'): (x: i32) -> infinite loop (fuel exhaustion test)
      5 (export 'boom'): () -> unreachable (trap test)
    """
    # Section 1: Type
    # type 0: (i32) -> (i32)
    # type 1: (i32, i32) -> (i32)
    # type 2: (i32, i32, i32) -> (i32)
    # type 3: () -> ()
    type_sec = _sec(
        1,
        _vec(
            [
                b"\x60\x01\x7f\x01\x7f",
                b"\x60\x02\x7f\x7f\x01\x7f",
                b"\x60\x03\x7f\x7f\x7f\x01\x7f",
                b"\x60\x00\x00",
            ]
        ),
    )

    # Section 2: Import: env.host_bias -> func type 0
    import_sec = _sec(2, _vec([_wstr("env") + _wstr("host_bias") + b"\x00" + _uleb(0)]))

    # Section 3: Function types for funcs 1..5
    func_sec = _sec(3, _vec([_uleb(1), _uleb(2), _uleb(1), _uleb(0), _uleb(3)]))

    # Section 4: Table: funcref min=1 max=2
    table_sec = _sec(4, _vec([b"\x70\x01\x01\x02"]))

    # Section 5: Memory: min=1 max=8
    mem_sec = _sec(5, _vec([b"\x01\x01\x08"]))

    # Section 6: Global: mutable i32 = 42
    global_sec = _sec(6, _vec([b"\x7f\x01\x41" + _sleb(42) + b"\x0b"]))

    # Section 7: Export
    export_sec = _sec(
        7,
        _vec(
            [
                _wstr("memory") + b"\x02" + _uleb(0),
                _wstr("g_counter") + b"\x03" + _uleb(0),
                _wstr("add_with_bias") + b"\x00" + _uleb(1),
                _wstr("xor_copy") + b"\x00" + _uleb(2),
                _wstr("indirect_call") + b"\x00" + _uleb(3),
                _wstr("spin_forever") + b"\x00" + _uleb(4),
                _wstr("boom") + b"\x00" + _uleb(5),
            ]
        ),
    )

    # Section 9: Element: active table 0 offset 0 -> [func 0]
    elem_sec = _sec(9, _vec([b"\x00\x41\x00\x0b" + _vec([_uleb(0)])]))

    # Section 10: Code bodies
    # Func 1: local.get 0; call 0; local.get 1; i32.add; end
    body1 = b"\x00\x20\x00\x10\x00\x20\x01\x6a\x0b"

    # Func 2: xor_copy(in_ptr=0, out_ptr=1, len=2) -> checksum
    # locals: 2 i32s: local 3 = i, local 4 = sum
    body2 = (
        b"\x01\x02\x7f"  # 1 local decl: 2 x i32
        b"\x02\x40"  # block $exit
        b"\x03\x40"  # loop $L
        b"\x20\x03\x20\x02\x4f\x0d\x01"  # local.get i; local.get len; i32.ge_u; br_if $exit
        b"\x20\x01\x20\x03\x6a"  # out_ptr + i
        b"\x20\x00\x20\x03\x6a\x2d\x00\x00"  # i32.load8_u (in_ptr + i)
        b"\x41" + _sleb(0x5A) + b"\x73"  # i32.xor 0x5A
        b"\x3a\x00\x00"  # i32.store8
        # sum += *(out_ptr + i)
        b"\x20\x04"
        b"\x20\x01\x20\x03\x6a\x2d\x00\x00"
        b"\x6a\x21\x04"  # local.set sum
        # i += 1
        b"\x20\x03\x41\x01\x6a\x21\x03"
        b"\x0c\x00"  # br $L
        b"\x0b\x0b"  # end loop, end block
        b"\x20\x04\x0b"  # local.get sum; end
    )

    # Func 3: indirect_call(table_idx=0, val=1) -> call_indirect type 0 table 0
    body3 = b"\x00\x20\x01\x20\x00\x11\x00\x00\x0b"

    # Func 4: spin_forever(x=0) -> loop { br 0 }
    body4 = b"\x00\x03\x40\x0c\x00\x0b\x20\x00\x0b"

    # Func 5: boom() -> unreachable
    body5 = b"\x00\x00\x0b"

    bodies = [_uleb(len(b)) + b for b in (body1, body2, body3, body4, body5)]
    code_sec = _sec(10, _vec(bodies))

    # Section 11: Data segment at offset 0x100
    data_payload = (
        b"HELLO_WASM_SECRET\x00\x01\x02"
        + struct.pack("<I", 0xDEADBEEF)
        + struct.pack("<Q", 0x0123456789ABCDEF)
        + b"\x00"
        + "CAFÉ_UTF8_STR".encode("utf-8")
        + b"\x00"
    )
    seg0 = b"\x00\x41" + _sleb(0x100) + b"\x0b" + _uleb(len(data_payload)) + data_payload
    data_sec = _sec(11, _vec([seg0]))

    # Section 0: Custom `name` section + custom `note` section
    name_sub0 = b"\x00" + _uleb(len(_wstr("test_mod"))) + _wstr("test_mod")
    fmap = _vec([_uleb(0) + _wstr("host_bias"), _uleb(1) + _wstr("add_with_bias")])
    name_sub1 = b"\x01" + _uleb(len(fmap)) + fmap
    custom_name = _sec(0, _wstr("name") + name_sub0 + name_sub1)
    custom_note = _sec(0, _wstr("note") + b"sidecar-test-note")

    return (
        b"\x00asm\x01\x00\x00\x00"
        + type_sec
        + import_sec
        + func_sec
        + table_sec
        + mem_sec
        + global_sec
        + export_sec
        + elem_sec
        + code_sec
        + data_sec
        + custom_name
        + custom_note
    )


def _build_start_loop_wasm() -> bytes:
    """Build a valid WASM module whose `start` function loops forever."""
    type_sec = _sec(1, _vec([b"\x60\x00\x00"]))
    func_sec = _sec(3, _vec([_uleb(0)]))
    start_sec = _sec(8, _uleb(0))
    body = b"\x00\x03\x40\x0c\x00\x0b\x0b"  # loop { br 0 }
    code_sec = _sec(10, _vec([_uleb(len(body)) + body]))
    return b"\x00asm\x01\x00\x00\x00" + type_sec + func_sec + start_sec + code_sec


def _build_fixed_mem_xor_wasm() -> bytes:
    """Build a valid WASM module with fixed max=1 memory to test bump-alloc fallback."""
    type_sec = _sec(1, _vec([b"\x60\x03\x7f\x7f\x7f\x01\x7f"]))
    func_sec = _sec(3, _vec([_uleb(0)]))
    mem_sec = _sec(5, _vec([b"\x01\x01\x01"]))  # min=1, max=1 (cannot grow)
    export_sec = _sec(7, _vec([_wstr("memory") + b"\x02\x00", _wstr("xor_copy") + b"\x00\x00"]))
    body = (
        b"\x01\x02\x7f"
        b"\x02\x40\x03\x40"
        b"\x20\x03\x20\x02\x4f\x0d\x01"
        b"\x20\x01\x20\x03\x6a\x20\x00\x20\x03\x6a\x2d\x00\x00\x41" + _sleb(0x5A) + b"\x73\x3a\x00\x00"
        b"\x20\x04\x20\x01\x20\x03\x6a\x2d\x00\x00\x6a\x21\x04"
        b"\x20\x03\x41\x01\x6a\x21\x03\x0c\x00\x0b\x0b\x20\x04\x0b"
    )
    code_sec = _sec(10, _vec([_uleb(len(body)) + body]))
    seg0 = b"\x00\x41" + _sleb(0x100) + b"\x0b" + _uleb(8) + b"STATIC!!"
    data_sec = _sec(11, _vec([seg0]))
    return b"\x00asm\x01\x00\x00\x00" + type_sec + func_sec + mem_sec + export_sec + code_sec + data_sec


def _build_reference_types_wasm() -> bytes:
    """Build a valid WASM module using reference-types (`ref.func` + `table.set`)."""
    # type 0: (i32) -> (i32)
    type_sec = _sec(1, _vec([b"\x60\x01\x7f\x01\x7f"]))
    # func 0: helper(x) = x + 1, func 1: apply(x) sets table[0] = ref.func 0 and calls indirect
    func_sec = _sec(3, _vec([_uleb(0), _uleb(0)]))
    # table 0: funcref min=2
    table_sec = _sec(4, _vec([b"\x70\x00\x02"]))
    export_sec = _sec(7, _vec([_wstr("apply") + b"\x00" + _uleb(1)]))
    # elem 0: active table 0 offset 0 -> [func 0] (also declares func 0 for ref.func)
    elem_sec = _sec(9, _vec([b"\x00\x41\x00\x0b" + _vec([_uleb(0)])]))
    # body 0: local.get 0; i32.const 1; i32.add; end
    body0 = b"\x00\x20\x00\x41\x01\x6a\x0b"
    # body 1: i32.const 1; ref.func 0; table.set 0; local.get 0; i32.const 1; call_indirect (type 0) (table 0); end
    body1 = b"\x00\x41\x01\xd2\x00\x26\x00\x20\x00\x41\x01\x11\x00\x00\x0b"
    code_sec = _sec(10, _vec([_uleb(len(body0)) + body0, _uleb(len(body1)) + body1]))
    return (
        b"\x00asm\x01\x00\x00\x00"
        + type_sec
        + func_sec
        + table_sec
        + export_sec
        + elem_sec
        + code_sec
    )


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Minimal stdlib HTTP/1.1 client over Unix Domain Socket for tests."""

    def __init__(self, socket_path: str, timeout: float = 15.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def _assert_response_key_order(tc: unittest.TestCase, resp: dict) -> None:
    keys = list(resp.keys())
    tc.assertGreaterEqual(len(keys), 3)
    tc.assertEqual(keys[:3], ["ok", "status", "error"])


# ---------------------------------------------------------------------------
# Pure-Python Parser, Security, Strings, Search Tests (no external deps)
# ---------------------------------------------------------------------------


class TestInputValidationAndSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.wasm_bytes = _build_rich_wasm()
        self.wasm_b64 = base64.b64encode(self.wasm_bytes).decode("ascii")

    def test_rejects_bad_magic(self) -> None:
        bad = base64.b64encode(b"NOT_WASM_BINARY_1234").decode("ascii")
        with self.assertRaises(engine.WasmInputError):
            engine.dispatch_action("inspect", {"wasm_base64": bad})

    def test_rejects_invalid_base64(self) -> None:
        with self.assertRaises(engine.WasmInputError):
            engine.dispatch_action("inspect", {"wasm_base64": "!!!not-base64!!!"})

    def test_rejects_max_input_bytes_exceeded(self) -> None:
        with self.assertRaises(engine.WasmInputError):
            engine.dispatch_action("inspect", {"wasm_base64": self.wasm_b64, "max_input_bytes": 32})

    def test_path_traversal_and_symlink_escape_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as outer_dir:
            outer = Path(outer_dir)
            root = outer / "files_root"
            root.mkdir()
            secret = outer / "outside.wasm"
            secret.write_bytes(self.wasm_bytes)
            inside = root / "valid.wasm"
            inside.write_bytes(self.wasm_bytes)
            escape_link = root / "escape.wasm"
            escape_link.symlink_to(secret)

            old_env = os.environ.get("WASM_FILES_ROOT")
            os.environ["WASM_FILES_ROOT"] = str(root)
            try:
                # Valid relative path succeeds
                res_rel = engine.dispatch_action("inspect", {"wasm_path": "valid.wasm"})
                self.assertTrue(res_rel["ok"])
                _assert_response_key_order(self, res_rel)

                # Valid absolute path inside root succeeds
                res_abs = engine.dispatch_action("inspect", {"wasm_path": str(inside)})
                self.assertTrue(res_abs["ok"])

                # Relative traversal fails
                with self.assertRaises(engine.WasmInputError):
                    engine.dispatch_action("inspect", {"wasm_path": "../outside.wasm"})

                # Absolute path outside root fails
                with self.assertRaises(engine.WasmInputError):
                    engine.dispatch_action("inspect", {"wasm_path": str(secret)})

                # Symlink escaping root fails
                with self.assertRaises(engine.WasmInputError):
                    engine.dispatch_action("inspect", {"wasm_path": "escape.wasm"})
            finally:
                if old_env is None:
                    os.environ.pop("WASM_FILES_ROOT", None)
                else:
                    os.environ["WASM_FILES_ROOT"] = old_env

    def test_max_output_bytes_enforced(self) -> None:
        res = engine.dispatch_action("inspect", {"wasm_base64": self.wasm_b64, "max_output_bytes": 512})
        _assert_response_key_order(self, res)
        serialized = json.dumps(res, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.assertLessEqual(len(serialized), 512)


class TestPurePythonInspectStringsSearch(unittest.TestCase):
    def setUp(self) -> None:
        self.wasm_bytes = _build_rich_wasm()
        self.wasm_b64 = base64.b64encode(self.wasm_bytes).decode("ascii")

    def test_inspect_metadata_and_call_graph(self) -> None:
        res = engine.dispatch_action("inspect", {"wasm_base64": self.wasm_b64})
        _assert_response_key_order(self, res)
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "ok")
        self.assertIsNone(res["error"])
        self.assertTrue(res["validated"])
        self.assertFalse(res["algorithm_certified"])
        self.assertEqual(res["version"], 1)
        self.assertEqual(res["module_name"], "test_mod")
        self.assertEqual(len(res["types"]), 4)
        self.assertEqual(len(res["imports"]), 1)
        self.assertEqual(res["imports"][0]["module"], "env")
        self.assertEqual(res["imports"][0]["name"], "host_bias")
        self.assertEqual(len(res["exports"]), 7)
        self.assertEqual(len(res["functions"]), 6)
        self.assertEqual(len(res["memories"]), 1)
        self.assertEqual(len(res["tables"]), 1)
        self.assertEqual(len(res["globals"]), 1)
        self.assertEqual(res["globals"][0]["init"], 42)
        self.assertEqual(len(res["data_segments"]), 1)
        self.assertEqual(res["data_segments"][0]["offset"], 0x100)
        self.assertEqual(res["data_segments"][0]["offset_hex"], "0x100")
        self.assertIn("HELLO_WASM_SECRET", res["data_segments"][0]["ascii_preview"])
        self.assertEqual({c["name"] for c in res["custom_sections"]}, {"name", "note"})

        # Call graph checks: direct call + call_indirect marked runtime-unknown
        cg_by_idx = {entry["func_index"]: entry for entry in res["call_graph"]}
        self.assertEqual(cg_by_idx[1]["direct_calls"], [0])
        self.assertIsNone(cg_by_idx[1]["indirect_calls"])
        self.assertEqual(cg_by_idx[3]["indirect_calls"], "runtime-unknown")
        self.assertEqual(cg_by_idx[3]["indirect_call_count"], 1)
        self.assertTrue(
            any(t.get("target") == "runtime-unknown" for t in cg_by_idx[3]["targets"])
        )

    def test_strings_extraction_and_filtering(self) -> None:
        res = engine.dispatch_action(
            "strings", {"wasm_base64": self.wasm_b64, "min_length": 4, "limit": 50}
        )
        _assert_response_key_order(self, res)
        self.assertTrue(res["ok"])
        vals = [s["value"] for s in res["strings"]]
        self.assertIn("HELLO_WASM_SECRET", vals)
        self.assertIn("CAFÉ_UTF8_STR", vals)
        hello = next(s for s in res["strings"] if s["value"] == "HELLO_WASM_SECRET")
        self.assertEqual(hello["offset"], 0x100)
        self.assertEqual(hello["offset_hex"], "0x100")
        self.assertEqual(hello["segment_index"], 0)
        self.assertEqual(hello["length"], len("HELLO_WASM_SECRET"))

        filtered = engine.dispatch_action(
            "strings", {"wasm_base64": self.wasm_b64, "contains": "UTF8"}
        )
        self.assertTrue(filtered["ok"])
        self.assertEqual(filtered["count"], 1)
        self.assertEqual(filtered["strings"][0]["value"], "CAFÉ_UTF8_STR")

    def test_search_data_hex_and_int_le(self) -> None:
        # Hex search for 0xDEADBEEF LE -> efbeadde
        res_hex = engine.dispatch_action(
            "search", {"wasm_base64": self.wasm_b64, "hex_pattern": "ef be ad de"}
        )
        _assert_response_key_order(self, res_hex)
        self.assertTrue(res_hex["ok"])
        self.assertEqual(res_hex["count"], 1)
        self.assertEqual(res_hex["hits"][0]["offset"], 0x100 + 20)

        # 32-bit int search
        res_i32 = engine.dispatch_action(
            "search", {"wasm_base64": self.wasm_b64, "int_value": 0xDEADBEEF, "bitwidth": 32}
        )
        self.assertTrue(res_i32["ok"])
        self.assertEqual(res_i32["count"], 1)
        self.assertEqual(res_i32["hits"][0]["match_type"], "i32_le")
        self.assertEqual(res_i32["hits"][0]["offset"], 0x100 + 20)

        # 64-bit int search
        res_i64 = engine.dispatch_action(
            "search", {"wasm_base64": self.wasm_b64, "int_value": 0x0123456789ABCDEF, "bitwidth": 64}
        )
        self.assertTrue(res_i64["ok"])
        self.assertEqual(res_i64["count"], 1)
        self.assertEqual(res_i64["hits"][0]["match_type"], "i64_le")
        self.assertEqual(res_i64["hits"][0]["offset"], 0x100 + 24)

    def test_engine_health(self) -> None:
        h = engine.engine_health()
        _assert_response_key_order(self, h)
        self.assertTrue(h["ok"])
        self.assertIn("wasmtime_available", h)
        self.assertIn("wabt_available", h)
        self.assertIn("binaryen_available", h)
        self.assertEqual(h["pid"], os.getpid())
        self.assertIn("git_sha", h)


# ---------------------------------------------------------------------------
# WABT / Binaryen Tooling Tests (skipped gracefully if tools absent)
# ---------------------------------------------------------------------------


class TestWabtAndBinaryenActions(unittest.TestCase):
    def setUp(self) -> None:
        self.wasm_bytes = _build_rich_wasm()
        self.wasm_b64 = base64.b64encode(self.wasm_bytes).decode("ascii")

    def test_decompile_wat_and_function_filter(self) -> None:
        if not engine._find_tool("wasm2wat"):
            self.skipTest("wasm2wat not installed")
        res = engine.dispatch_action(
            "decompile",
            {"wasm_base64": self.wasm_b64, "format": "wat", "function": "add_with_bias"},
        )
        _assert_response_key_order(self, res)
        self.assertTrue(res["ok"])
        self.assertEqual(res["format"], "wat")
        self.assertIn("i32.add", res["text"])
        self.assertNotIn("unreachable", res["text"])

    def test_decompile_default_or_fallback(self) -> None:
        if not (engine._find_tool("wasm-decompile") or engine._find_tool("wasm2wat")):
            self.skipTest("no wabt decompiler installed")
        res = engine.dispatch_action(
            "decompile", {"wasm_base64": self.wasm_b64, "max_chars": 200}
        )
        _assert_response_key_order(self, res)
        self.assertTrue(res["ok"])
        self.assertLessEqual(len(res["text"]), 200)
        self.assertTrue(res["truncated"])

    def test_decompile_optimize_flag(self) -> None:
        if not engine._find_tool("wasm-opt"):
            # Verify clear error when wasm-opt is absent
            res = engine.dispatch_action(
                "decompile", {"wasm_base64": self.wasm_b64, "format": "wat", "optimize": True}
            )
            _assert_response_key_order(self, res)
            self.assertFalse(res["ok"])
            self.assertEqual(res["status"], "tool_unavailable")
            return
        res = engine.dispatch_action(
            "decompile", {"wasm_base64": self.wasm_b64, "format": "wat", "optimize": True}
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["optimized"])
        self.assertIsNone(res["optimize_warning"])

    def test_decompile_optimize_passes_all_features_on_reference_types(self) -> None:
        samples: list[tuple[str, bytes]] = [("synthetic_ref_types", _build_reference_types_wasm())]
        if W2_DIAGNOSTIC_WASM_PATH.is_file():
            samples.append(("w2_diagnostic", W2_DIAGNOSTIC_WASM_PATH.read_bytes()))

        real_wasm2wat = engine._find_tool("wasm2wat")
        real_wasm_opt = engine._find_tool("wasm-opt")

        for label, ref_bytes in samples:
            with self.subTest(sample=label):
                ref_b64 = base64.b64encode(ref_bytes).decode("ascii")

                # Validate with real wabt wasm-validate --enable-all when installed
                insp = engine.dispatch_action("inspect", {"wasm_base64": ref_b64})
                self.assertTrue(insp["ok"])
                self.assertTrue(insp["validated"], insp.get("validation_error"))

                if real_wasm_opt and real_wasm2wat:
                    res = engine.dispatch_action(
                        "decompile", {"wasm_base64": ref_b64, "format": "wat", "optimize": True}
                    )
                    _assert_response_key_order(self, res)
                    self.assertTrue(res["ok"])
                    self.assertTrue(res["optimized"])
                    self.assertIsNone(res["optimize_warning"])
                    self.assertTrue(res["text"].strip())
                    continue

                # Verify `--all-features` is passed to wasm-opt and `--enable-all` to wasm2wat
                seen_cmds: list[list[str]] = []
                real_run_tool = engine._run_tool

                def fake_find_tool(name: str) -> str | None:
                    if name == "wasm-opt":
                        return "/mock/wasm-opt"
                    if name == "wasm2wat":
                        return real_wasm2wat or "/mock/wasm2wat"
                    return None

                def fake_run_tool(cmd: list[str], timeout_s: float = 15.0) -> tuple[int, str, str]:
                    seen_cmds.append(list(cmd))
                    if cmd[0] == "/mock/wasm-opt":
                        # Simulate successful optimization by copying input -> output
                        out_idx = cmd.index("-o") + 1
                        in_idx = out_idx - 2
                        shutil.copyfile(cmd[in_idx], cmd[out_idx])
                        return 0, "", ""
                    if real_wasm2wat and cmd[0] == real_wasm2wat:
                        return real_run_tool(cmd, timeout_s=timeout_s)
                    return 0, "(module (func (export \"apply\") ref.func 0 table.set 0))", ""

                with (
                    mock.patch.object(engine, "_find_tool", side_effect=fake_find_tool),
                    mock.patch.object(engine, "_run_tool", side_effect=fake_run_tool),
                ):
                    res = engine.dispatch_action(
                        "decompile", {"wasm_base64": ref_b64, "format": "wat", "optimize": True}
                    )

                _assert_response_key_order(self, res)
                self.assertTrue(res["ok"])
                self.assertTrue(res["optimized"])
                self.assertIsNone(res["optimize_warning"])
                self.assertIn("ref.func", res["text"])
                self.assertIn("table.set", res["text"])
                opt_cmds = [c for c in seen_cmds if c[0] == "/mock/wasm-opt"]
                self.assertEqual(len(opt_cmds), 1)
                self.assertIn("-O3", opt_cmds[0])
                self.assertIn("--all-features", opt_cmds[0])
                wat_cmds = [c for c in seen_cmds if c[0] != "/mock/wasm-opt"]
                self.assertEqual(len(wat_cmds), 1)
                self.assertIn("--enable-all", wat_cmds[0])

    def test_decompile_optimize_fail_soft_on_wasm_opt_error_and_timeout(self) -> None:
        real_wasm2wat = engine._find_tool("wasm2wat")
        real_run_tool = engine._run_tool

        def fake_find_tool(name: str) -> str | None:
            if name == "wasm-opt":
                return "/mock/wasm-opt"
            if name == "wasm2wat":
                return real_wasm2wat or "/mock/wasm2wat"
            return None

        # Case 1: wasm-opt returns non-zero exit with multi-line long stderr
        long_err = "Fatal: exotic feature unsupported\nsecond line\n" + ("E" * 260)

        def fake_run_fail(cmd: list[str], timeout_s: float = 15.0) -> tuple[int, str, str]:
            if cmd[0] == "/mock/wasm-opt":
                return 1, "", long_err
            if real_wasm2wat and cmd[0] == real_wasm2wat:
                return real_run_tool(cmd, timeout_s=timeout_s)
            return 0, "(module (func (export \"add_with_bias\") i32.add))", ""

        with (
            mock.patch.object(engine, "_find_tool", side_effect=fake_find_tool),
            mock.patch.object(engine, "_run_tool", side_effect=fake_run_fail),
        ):
            res = engine.dispatch_action(
                "decompile", {"wasm_base64": self.wasm_b64, "format": "wat", "optimize": True}
            )

        _assert_response_key_order(self, res)
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "ok")
        self.assertFalse(res["optimized"])
        self.assertTrue(res["text"].strip())
        self.assertIsInstance(res["optimize_warning"], str)
        self.assertTrue(res["optimize_warning"].startswith("wasm-opt skipped: "))
        self.assertNotIn("\n", res["optimize_warning"])
        self.assertLessEqual(len(res["optimize_warning"]), 200)

        # Case 2: wasm-opt times out -> still fails soft
        def fake_run_timeout(cmd: list[str], timeout_s: float = 15.0) -> tuple[int, str, str]:
            if cmd[0] == "/mock/wasm-opt":
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout_s)
            if real_wasm2wat and cmd[0] == real_wasm2wat:
                return real_run_tool(cmd, timeout_s=timeout_s)
            return 0, "(module (func (export \"add_with_bias\") i32.add))", ""

        with (
            mock.patch.object(engine, "_find_tool", side_effect=fake_find_tool),
            mock.patch.object(engine, "_run_tool", side_effect=fake_run_timeout),
        ):
            res_to = engine.dispatch_action(
                "decompile", {"wasm_base64": self.wasm_b64, "format": "wat", "optimize": True}
            )

        _assert_response_key_order(self, res_to)
        self.assertTrue(res_to["ok"])
        self.assertFalse(res_to["optimized"])
        self.assertTrue(res_to["text"].strip())
        self.assertIn("timed out", res_to["optimize_warning"])
        self.assertLessEqual(len(res_to["optimize_warning"]), 200)

    def test_wabt_enable_all_graceful_retry_on_older_binary(self) -> None:
        calls: list[list[str]] = []

        def fake_run(cmd: list[str], timeout_s: float = 15.0) -> tuple[int, str, str]:
            calls.append(list(cmd))
            if "--enable-all" in cmd:
                return 1, "", "wasm2wat: unknown option '--enable-all'"
            return 0, "(module)", ""

        with mock.patch.object(engine, "_run_tool", side_effect=fake_run):
            rc, out, _err = engine._run_wabt_tool(["/old/wasm2wat"], "/tmp/a.wasm", enable_all=True)

        self.assertEqual(rc, 0)
        self.assertEqual(out, "(module)")
        self.assertEqual(
            calls,
            [
                ["/old/wasm2wat", "--enable-all", "/tmp/a.wasm"],
                ["/old/wasm2wat", "/tmp/a.wasm"],
            ],
        )

    def test_disasm_and_search_mnemonic(self) -> None:
        if not (engine._find_tool("wasm-objdump") or engine._find_tool("wasm2wat")):
            self.skipTest("wasm-objdump and wasm2wat not installed")
        res = engine.dispatch_action(
            "disasm", {"wasm_base64": self.wasm_b64, "function": "xor_copy", "max_lines": 50}
        )
        _assert_response_key_order(self, res)
        self.assertTrue(res["ok"])
        self.assertIn("i32.xor", res["text"])

        srch = engine.dispatch_action(
            "search", {"wasm_base64": self.wasm_b64, "mnemonic": "call_indirect"}
        )
        _assert_response_key_order(self, srch)
        self.assertTrue(srch["ok"])
        self.assertGreaterEqual(srch["count"], 1)
        self.assertEqual(srch["hits"][0]["scope"], "disasm")


# ---------------------------------------------------------------------------
# Wasmtime Dynamic Execution Tests (skipped only if wasmtime absent)
# ---------------------------------------------------------------------------


@unittest.skipIf(engine.wasmtime is None, "wasmtime not installed")
class TestWasmtimeExecution(unittest.TestCase):
    def setUp(self) -> None:
        self.wasm_bytes = _build_rich_wasm()
        self.wasm_b64 = base64.b64encode(self.wasm_bytes).decode("ascii")

    def test_call_auto_stub_and_import_stubs(self) -> None:
        # auto_stub=True returns 0 for env.host_bias and records missing_imports
        res = engine.dispatch_action(
            "call",
            {"wasm_base64": self.wasm_b64, "export": "add_with_bias", "args": [10, 5]},
        )
        _assert_response_key_order(self, res)
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["ret"], 5)
        self.assertEqual(res["ret_hex"], "0x5")
        self.assertGreater(res["fuel_consumed"], 0)
        self.assertEqual(
            res["missing_imports"],
            [{"module": "env", "name": "host_bias", "count": 1}],
        )

        # Declarative import_stubs overrides return value
        res2 = engine.dispatch_action(
            "call",
            {
                "wasm_base64": self.wasm_b64,
                "export": "add_with_bias",
                "args": [{"type": "i32", "value": 10}, {"type": "i32", "value": 5}],
                "import_stubs": {"env.host_bias": 100},
            },
        )
        self.assertTrue(res2["ok"])
        self.assertEqual(res2["ret"], 105)
        self.assertEqual(res2["ret_hex"], "0x69")
        self.assertEqual(res2["missing_imports"], [])

        # auto_stub=False rejects unresolved imports
        res3 = engine.dispatch_action(
            "call",
            {
                "wasm_base64": self.wasm_b64,
                "export": "add_with_bias",
                "args": [1, 2],
                "auto_stub": False,
            },
        )
        _assert_response_key_order(self, res3)
        self.assertFalse(res3["ok"])
        self.assertEqual(res3["status"], "missing_import")

    def test_call_typed_buffers_and_memory_rw(self) -> None:
        raw_in = b"ABCD"
        expected_out = bytes(b ^ 0x5A for b in raw_in)
        expected_sum = sum(expected_out)

        res = engine.dispatch_action(
            "call",
            {
                "wasm_base64": self.wasm_b64,
                "export": "xor_copy",
                "args": [
                    {"type": "utf8", "value": "ABCD", "name": "src"},
                    {"type": "out_buf", "size": 4, "name": "dst"},
                    4,
                ],
                "memory_writes": [{"offset": "0x200", "hex": "cafe"}],
                "read_memory": [{"offset": 0x200, "size": 2}],
            },
        )
        _assert_response_key_order(self, res)
        self.assertTrue(res["ok"])
        self.assertEqual(res["ret"], expected_sum)
        self.assertEqual(res["read_memory"][0]["hex"], "cafe")
        dst_buf = next(b for b in res["out_buffers"] if b["name"] == "dst")
        self.assertEqual(dst_buf["hex"], expected_out.hex())

    def test_call_fuel_exhausted_and_trap(self) -> None:
        res_fuel = engine.dispatch_action(
            "call",
            {
                "wasm_base64": self.wasm_b64,
                "export": "spin_forever",
                "args": [0],
                "max_fuel": 500,
            },
        )
        _assert_response_key_order(self, res_fuel)
        self.assertFalse(res_fuel["ok"])
        self.assertEqual(res_fuel["status"], "fuel_exhausted")
        self.assertGreater(res_fuel["fuel_consumed"], 0)

        res_trap = engine.dispatch_action(
            "call",
            {"wasm_base64": self.wasm_b64, "export": "boom", "args": []},
        )
        _assert_response_key_order(self, res_trap)
        self.assertFalse(res_trap["ok"])
        self.assertEqual(res_trap["status"], "trap")

    def test_init_fuel_exhausted(self) -> None:
        loop_wasm_b64 = base64.b64encode(_build_start_loop_wasm()).decode("ascii")
        res = engine.dispatch_action(
            "memory_dump",
            {"wasm_base64": loop_wasm_b64, "init_max_fuel": 500},
        )
        _assert_response_key_order(self, res)
        self.assertFalse(res["ok"])
        self.assertEqual(res["status"], "init_fuel_exhausted")

    def test_batch_oracle_with_diff(self) -> None:
        res = engine.dispatch_action(
            "batch_oracle",
            {
                "wasm_base64": self.wasm_b64,
                "export": "add_with_bias",
                "import_stubs": {"env.host_bias": 10},
                "diff_from_row0": True,
                "rows": [
                    {"tag": "base", "args": [0, 5]},
                    {"tag": "plus_3", "args": [0, 8]},
                ],
            },
        )
        _assert_response_key_order(self, res)
        self.assertTrue(res["ok"])
        self.assertEqual(res["row_count"], 2)
        self.assertEqual(res["rows"][0]["ret"], 15)
        self.assertEqual(res["rows"][1]["ret"], 18)
        self.assertTrue(res["rows"][1]["diff_from_row0"]["ret_changed"])
        self.assertEqual(res["rows"][1]["diff_from_row0"]["ret_delta"], 3)

        # >64 rows rejected
        with self.assertRaises(engine.WasmInputError):
            engine.dispatch_action(
                "batch_oracle",
                {
                    "wasm_base64": self.wasm_b64,
                    "export": "add_with_bias",
                    "rows": [{"args": [0, i]} for i in range(65)],
                },
            )

    def test_call_bytes_arg_and_fixed_memory_fallback(self) -> None:
        fixed_b64 = base64.b64encode(_build_fixed_mem_xor_wasm()).decode("ascii")
        res = engine.dispatch_action(
            "call",
            {
                "wasm_base64": fixed_b64,
                "export": "xor_copy",
                "args": [
                    {"type": "bytes", "hex": "01020304", "name": "in"},
                    {"type": "out_buf", "size": 4, "name": "out"},
                    4,
                ],
                "read_memory": [{"offset": 0x100, "size": 8}],
            },
        )
        _assert_response_key_order(self, res)
        self.assertTrue(res["ok"])
        # Static data at 0x100 was not clobbered by fallback bump allocator
        self.assertEqual(bytes.fromhex(res["read_memory"][0]["hex"]), b"STATIC!!")
        out_entry = next(b for b in res["out_buffers"] if b["name"] == "out")
        self.assertEqual(bytes.fromhex(out_entry["hex"]), bytes(b ^ 0x5A for b in b"\x01\x02\x03\x04"))

    def test_batch_oracle_out_buf_diff(self) -> None:
        res = engine.dispatch_action(
            "batch_oracle",
            {
                "wasm_base64": self.wasm_b64,
                "export": "xor_copy",
                "diff_from_row0": True,
                "rows": [
                    {
                        "tag": "r0",
                        "args": [
                            {"type": "bytes", "hex": "11223344"},
                            {"type": "out_buf", "size": 4, "name": "dst"},
                            4,
                        ],
                    },
                    {
                        "tag": "r1",
                        "args": [
                            {"type": "bytes", "hex": "11ff3344"},
                            {"type": "out_buf", "size": 4, "name": "dst"},
                            4,
                        ],
                    },
                ],
            },
        )
        self.assertTrue(res["ok"])
        diff = res["rows"][1]["diff_from_row0"]
        self.assertIn("out_buffer_diffs", diff)
        self.assertEqual(diff["out_buffer_diffs"][0]["first_changed_offsets"], [1])

    def test_memory_dump(self) -> None:
        res_slice = engine.dispatch_action(
            "memory_dump",
            {"wasm_base64": self.wasm_b64, "offset": "0x100", "size": 17},
        )
        _assert_response_key_order(self, res_slice)
        self.assertTrue(res_slice["ok"])
        self.assertEqual(res_slice["memory_pages"], 1)
        self.assertEqual(bytes.fromhex(res_slice["hex"]), b"HELLO_WASM_SECRET")

        res_default = engine.dispatch_action(
            "memory_dump", {"wasm_base64": self.wasm_b64}
        )
        self.assertTrue(res_default["ok"])
        self.assertEqual(res_default["memory_pages"], 1)
        self.assertEqual(len(res_default["segments"]), 1)
        self.assertEqual(res_default["segments"][0]["offset"], 0x100)

    def test_diagnostic_target_wasm_if_present(self) -> None:
        if not DIAGNOSTIC_WASM_PATH.is_file():
            self.skipTest(f"diagnostic target.wasm not found at {DIAGNOSTIC_WASM_PATH}")
        b64 = base64.b64encode(DIAGNOSTIC_WASM_PATH.read_bytes()).decode("ascii")

        insp = engine.dispatch_action("inspect", {"wasm_base64": b64})
        self.assertTrue(insp["ok"])
        self.assertTrue(insp["validated"])
        self.assertEqual(insp["exports"], [{"name": "apply", "kind": "func", "index": 1}])
        self.assertEqual(insp["call_graph"][0]["direct_calls"], [0])

        call_auto = engine.dispatch_action(
            "call", {"wasm_base64": b64, "export": "apply", "args": [10]}
        )
        self.assertTrue(call_auto["ok"])
        self.assertEqual(call_auto["ret"], 7)
        self.assertEqual(
            call_auto["missing_imports"],
            [{"module": "env", "name": "host_bias", "count": 1}],
        )

        call_stub = engine.dispatch_action(
            "call",
            {
                "wasm_base64": b64,
                "export": "apply",
                "args": [10],
                "import_stubs": {"env.host_bias": 35},
            },
        )
        self.assertTrue(call_stub["ok"])
        self.assertEqual(call_stub["ret"], 42)
        self.assertEqual(call_stub["ret_hex"], "0x2a")
        self.assertEqual(call_stub["missing_imports"], [])


# ---------------------------------------------------------------------------
# UDS HTTP/1.1 Worker Server Tests
# ---------------------------------------------------------------------------


class TestUDSWorkerHTTP(unittest.TestCase):
    def test_health_and_run_over_uds(self) -> None:
        wasm_b64 = base64.b64encode(_build_rich_wasm()).decode("ascii")
        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = str(Path(tmpdir) / "worker-test.sock")
            srv = worker.WasmUnixServer(sock_path, worker.WasmRequestHandler)
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            th.start()
            try:
                # GET /health
                conn = _UnixHTTPConnection(sock_path)
                conn.request("GET", "/health")
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                _assert_response_key_order(self, data)
                self.assertTrue(data["ok"])
                self.assertEqual(data["status"], "ok")
                self.assertIn("inspect", data["actions"])
                conn.close()

                # POST /run (flat payload) -> inspect
                conn = _UnixHTTPConnection(sock_path)
                body = json.dumps({"action": "inspect", "wasm_base64": wasm_b64}).encode()
                conn.request(
                    "POST",
                    "/run",
                    body=body,
                    headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
                )
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                _assert_response_key_order(self, data)
                self.assertTrue(data["ok"])
                self.assertIn("elapsed_ms", data)
                self.assertEqual(data["version"], 1)
                conn.close()

                # POST /run (nested payload) -> strings
                conn = _UnixHTTPConnection(sock_path)
                body = json.dumps(
                    {"action": "strings", "payload": {"wasm_base64": wasm_b64, "contains": "SECRET"}}
                ).encode()
                conn.request(
                    "POST",
                    "/run",
                    body=body,
                    headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
                )
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                _assert_response_key_order(self, data)
                self.assertTrue(data["ok"])
                self.assertEqual(data["count"], 1)
                conn.close()

                # POST /run (flat payload with list `args` for `call`, if wasmtime installed)
                if engine.wasmtime is not None:
                    conn = _UnixHTTPConnection(sock_path)
                    body = json.dumps(
                        {
                            "action": "call",
                            "wasm_base64": wasm_b64,
                            "export": "add_with_bias",
                            "args": [1, 41],
                            "import_stubs": {"env.host_bias": 1},
                        }
                    ).encode()
                    conn.request(
                        "POST",
                        "/run",
                        body=body,
                        headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
                    )
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    data = json.loads(resp.read().decode("utf-8"))
                    _assert_response_key_order(self, data)
                    self.assertTrue(data["ok"])
                    self.assertEqual(data["ret"], 42)
                    conn.close()

                # POST /run (unknown action -> 400 with ok/status/error first)
                conn = _UnixHTTPConnection(sock_path)
                body = json.dumps({"action": "nope"}).encode()
                conn.request(
                    "POST",
                    "/run",
                    body=body,
                    headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
                )
                resp = conn.getresponse()
                self.assertEqual(resp.status, 400)
                data = json.loads(resp.read().decode("utf-8"))
                _assert_response_key_order(self, data)
                self.assertFalse(data["ok"])
                conn.close()

                # GET /nope -> 404
                conn = _UnixHTTPConnection(sock_path)
                conn.request("GET", "/nope")
                resp = conn.getresponse()
                self.assertEqual(resp.status, 404)
                data = json.loads(resp.read().decode("utf-8"))
                _assert_response_key_order(self, data)
                conn.close()

                # POST /run with Content-Length > MAX_BODY_BYTES -> 413
                conn = _UnixHTTPConnection(sock_path)
                conn.putrequest("POST", "/run")
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Content-Length", str(worker.MAX_BODY_BYTES + 1))
                conn.endheaders()
                resp = conn.getresponse()
                self.assertEqual(resp.status, 413)
                data = json.loads(resp.read().decode("utf-8"))
                _assert_response_key_order(self, data)
                self.assertEqual(data["status"], "payload_too_large")
                conn.close()
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=2)

    def test_worker_subprocess_serve_and_sigterm(self) -> None:
        import signal
        import subprocess

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            files_root = tmp / "files"
            files_root.mkdir()
            (files_root / "sample.wasm").write_bytes(_build_rich_wasm())
            sock_path = tmp / "ipc" / "worker-1.sock"

            env = os.environ.copy()
            env["WASM_SOCKET_PATH"] = str(sock_path)
            env["WASM_FILES_ROOT"] = str(files_root)

            with subprocess.Popen(
                [sys.executable, str(_THIS_DIR / "worker.py")],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            ) as proc:
                try:
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline and not sock_path.exists():
                        time.sleep(0.05)
                    self.assertTrue(sock_path.exists(), "worker did not bind UDS socket in time")

                    conn = _UnixHTTPConnection(str(sock_path))
                    body = json.dumps({"action": "inspect", "wasm_path": "sample.wasm"}).encode()
                    conn.request(
                        "POST",
                        "/run",
                        body=body,
                        headers={"Content-Type": "application/json", "Content-Length": str(len(body))},
                    )
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 200)
                    data = json.loads(resp.read().decode("utf-8"))
                    _assert_response_key_order(self, data)
                    self.assertTrue(data["ok"])
                    self.assertEqual(data["source"], {"source": "file", "path": "sample.wasm"})
                    conn.close()
                finally:
                    proc.send_signal(signal.SIGTERM)
                    proc.wait(timeout=5)
                self.assertEqual(proc.returncode, 0)
            self.assertFalse(sock_path.exists())


if __name__ == "__main__":
    unittest.main()
