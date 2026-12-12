"""Unit & UDS integration tests for sidecar/symexec (engine.py + worker.py)."""

from __future__ import annotations

import http.client
import json
import socket
import struct
import tempfile
import threading
import time
import unittest
from pathlib import Path

import engine
import worker


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Minimal stdlib HTTP/1.1 client over Unix Domain Socket for tests."""

    def __init__(self, socket_path: str, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


class TestSafeASTSecurity(unittest.TestCase):
    def test_rejects_code_injection_attempts(self) -> None:
        malicious = [
            "__import__('os').system('id')",
            "(lambda x: x)(1)",
            "[x for x in range(10)]",
            "x.__class__.__mro__",
            "open('/etc/passwd')",
            "eval('1+1')",
        ]
        for expr in malicious:
            with self.subTest(expr=expr):
                with self.assertRaises(engine.SymExecInputError):
                    engine.simplify_mba({"expr": expr, "bitwidth": 64})


class TestSimplifyMBA(unittest.TestCase):
    def test_linear_mba_add(self) -> None:
        res = engine.simplify_mba({"expr": "(x ^ y) + 2 * (x & y)", "bitwidth": 64})
        self.assertTrue(res["ok"])
        self.assertTrue(res["proved_equivalent"])
        self.assertEqual(res["simplified"], "x + y")
        self.assertEqual(res["bitwidth"], 64)

    def test_demorgan_and(self) -> None:
        res = engine.simplify_mba({"expr": "~(~x | ~y)", "bitwidth": 32})
        self.assertTrue(res["ok"])
        self.assertTrue(res["proved_equivalent"])
        self.assertEqual(res["simplified"], "x & y")

    def test_or_plus_and_equals_add(self) -> None:
        res = engine.simplify_mba({"expr": "(x | y) + (x & y)", "bitwidth": 16})
        self.assertTrue(res["ok"])
        self.assertTrue(res["proved_equivalent"])
        self.assertEqual(res["simplified"], "x + y")

    def test_or_minus_and_equals_xor(self) -> None:
        res = engine.simplify_mba({"expr": "(x | y) - (x & y)", "bitwidth": 8})
        self.assertTrue(res["ok"])
        self.assertTrue(res["proved_equivalent"])
        self.assertEqual(res["simplified"], "x ^ y")

    def test_polynomial_nonlinear_mba(self) -> None:
        res = engine.simplify_mba({"expr": "(x + y) * (x - y) + y * y", "bitwidth": 32})
        self.assertTrue(res["ok"])
        self.assertTrue(res["proved_equivalent"])
        self.assertIn(res["simplified"], ("x**2", "x * x"))


class TestProveOpaque(unittest.TestCase):
    def test_arm64_always_taken(self) -> None:
        # eor x0, x0, x0   -> ca000000 -> LE: 00 00 00 ca
        # cmp x0, #0       -> f100001f -> LE: 1f 00 00 f1
        # b.eq #0x18       -> 54000080 -> LE: 80 00 00 54
        code_hex = "000000ca1f0000f180000054"
        res = engine.prove_opaque({"code_hex": code_hex, "arch": "arm64", "base_addr": "0x1000"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["verdict"], "ALWAYS_TAKEN")
        self.assertEqual(res["branch_addr"], "0x1008")

    def test_arm64_never_taken(self) -> None:
        # orr w1, w0, #1   -> 32000001 -> LE: 01 00 00 32
        # cbz w1, #0x10    -> 34000081 -> LE: 81 00 00 34
        code_hex = "0100003281000034"
        res = engine.prove_opaque({"code_hex": code_hex, "arch": "arm64", "base_addr": 0x2000})
        self.assertTrue(res["ok"])
        self.assertEqual(res["verdict"], "NEVER_TAKEN")

    def test_arm64_input_dependent_unsigned_hi(self) -> None:
        # cmp w0, #10      -> 7100281f -> LE: 1f 28 00 71
        # b.hi #0x10       -> 54000088 -> LE: 88 00 00 54
        code_hex = "1f28007188000054"
        res = engine.prove_opaque({"code_hex": code_hex, "arch": "arm64"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["verdict"], "INPUT_DEPENDENT")
        self.assertIsNotNone(res["taken_witness"])
        self.assertIsNotNone(res["not_taken_witness"])
        taken_w0 = int(res["taken_witness"]["x0"], 16) & 0xFFFFFFFF
        not_taken_w0 = int(res["not_taken_witness"]["x0"], 16) & 0xFFFFFFFF
        self.assertGreater(taken_w0, 10)
        self.assertLessEqual(not_taken_w0, 10)

    def test_x86_64_always_taken_and_input_dependent(self) -> None:
        # xor eax, eax (31 c0); test eax, eax (85 c0); je +0x10 (74 10)
        res = engine.prove_opaque({"code_hex": "31c085c07410", "arch": "x86_64"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["verdict"], "ALWAYS_TAKEN")

        # cmp eax, 5 (83 f8 05); ja +0x10 (77 10)
        res2 = engine.prove_opaque({"code_hex": "83f8057710", "arch": "x86_64"})
        self.assertTrue(res2["ok"])
        self.assertEqual(res2["verdict"], "INPUT_DEPENDENT")
        taken_eax = int(res2["taken_witness"]["rax"], 16) & 0xFFFFFFFF
        not_taken_eax = int(res2["not_taken_witness"]["rax"], 16) & 0xFFFFFFFF
        self.assertGreater(taken_eax, 5)
        self.assertLessEqual(not_taken_eax, 5)


class TestSolvePath(unittest.TestCase):
    def test_arm64_solve_path_sat_and_unsat(self) -> None:
        # add w0, w0, #7   -> 11001c00 -> LE: 00 1c 00 11
        # sub w0, w0, #2   -> 51000800 -> LE: 00 08 00 51
        code_hex = "001c001100080051"
        res = engine.solve_path(
            {
                "code_hex": code_hex,
                "arch": "arm64",
                "symbolic_vars": ["x0"],
                "target_constraints": ["w0 == 0x1337"],
            }
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["verdict"], "SAT")
        w0_in = int(res["witness"]["x0"], 16) & 0xFFFFFFFF
        self.assertEqual((w0_in + 7 - 2) & 0xFFFFFFFF, 0x1337)

        # Unsat: eor x0, x0, x0; constraint x0 == 1
        res_unsat = engine.solve_path(
            {
                "code_hex": "000000ca",
                "arch": "arm64",
                "target_constraints": [{"reg": "x0", "equals": 1}],
            }
        )
        self.assertEqual(res_unsat["verdict"], "UNSAT")


class TestSliceTrace(unittest.TestCase):
    def test_slice_trace_removes_dead_insns_and_simplifies_mba(self) -> None:
        trace = [
            {"address": "0x1000", "mnemonic": "mov", "op_str": "x9, #0x123"},
            {"address": "0x1004", "mnemonic": "eor", "op_str": "x2, x0, x1"},
            {"address": "0x1008", "mnemonic": "add", "op_str": "x10, x9, #4"},
            {"address": "0x100c", "mnemonic": "and", "op_str": "x3, x0, x1"},
            {"address": "0x1010", "mnemonic": "lsl", "op_str": "x3, x3, #1"},
            {"address": "0x1014", "mnemonic": "add", "op_str": "x0, x2, x3"},
        ]
        res = engine.slice_trace({"trace": trace, "arch": "arm64", "target_reg": "x0"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["total_insns"], 6)
        self.assertEqual(res["slice_length"], 4)
        self.assertEqual(res["depends_on"], ["x0", "x1"])
        self.assertEqual(res["simplified"], "x0 + x1")
        self.assertTrue(res["proved_equivalent"])
        self.assertEqual(res["mode"], "linear_window")
        self.assertEqual(res["length_unit"], "bytes")
        self.assertEqual(res["skipped_instructions"], [])
        self.assertEqual(res["warnings"], [])

    def test_slice_trace_rejects_invalid_target_reg_before_lifting(self) -> None:
        trace = [
            {"address": "0x1000", "mnemonic": "add", "op_str": "x0, x1, #1"},
        ]
        with self.assertRaises(engine.SymExecInputError) as ctx:
            engine.slice_trace({"trace": trace, "arch": "arm64", "target_reg": "q0"})
        msg = str(ctx.exception)
        self.assertIn("q0", msg)
        self.assertIn("arm64", msg)

    def test_slice_trace_skips_arm64_simd_fp_insns_without_crashing(self) -> None:
        trace = [
            {"address": "0x1000", "mnemonic": "str", "op_str": "q0, [sp, #0x10]"},
            {"address": "0x1004", "mnemonic": "ldr", "op_str": "q1, [sp, #0x20]"},
            {"address": "0x1008", "mnemonic": "stp", "op_str": "q0, q1, [sp, #-0x20]!"},
            {"address": "0x100c", "mnemonic": "add", "op_str": "x0, x1, #0x10"},
            {"address": "0x1010", "mnemonic": "fmov", "op_str": "x2, d0"},
            {"address": "0x1014", "mnemonic": "add", "op_str": "x0, x0, #0x20"},
        ]
        res = engine.slice_trace({"trace": trace, "arch": "arm64", "target_reg": "x0"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["mode"], "linear_window")
        self.assertEqual(res["length_unit"], "bytes")
        self.assertEqual(res["depends_on"], ["x1"])
        self.assertEqual(len(res["skipped_instructions"]), 4)
        self.assertTrue(any("q0" in item["reason"] for item in res["skipped_instructions"]))
        self.assertTrue(any("d0" in item["reason"] for item in res["skipped_instructions"]))
        self.assertTrue(len(res["warnings"]) >= 1)

    def test_slice_trace_warns_on_computed_indirect_branch(self) -> None:
        trace = [
            {"address": "0x1000", "mnemonic": "add", "op_str": "x8, x0, #0x10"},
            {"address": "0x1004", "mnemonic": "br", "op_str": "x8"},
        ]
        res = engine.slice_trace({"trace": trace, "arch": "arm64", "target_reg": "pc"})
        self.assertTrue(res["ok"])
        self.assertEqual(res["mode"], "linear_window")
        self.assertEqual(res["length_unit"], "bytes")
        self.assertTrue(any("br x8" in w for w in res["warnings"]))
        self.assertTrue(any("program counter" in w for w in res["warnings"]))


class TestSolveIndirect(unittest.TestCase):
    def test_arm64_signed_jump_table(self) -> None:
        # ldrsw x13, [x1, w0, uxtw #2] -> b8a0582d -> LE: 2d 58 a0 b8
        # add   x14, x1, x13           -> 8b0d002e -> LE: 2e 00 0d 8b
        code_hex = "2d58a0b82e000d8b"
        table_base = 0x100000
        offsets = [0x100, 0x200, -0x40, 0x450]
        table_bytes = b"".join(struct.pack("<i", off) for off in offsets)

        res = engine.solve_indirect(
            {
                "code_hex": code_hex,
                "arch": "arm64",
                "base_addr": "0x1000",
                "target_reg": "x14",
                "table_base": hex(table_base),
                "table_hex": table_bytes.hex(),
                "entry_size": 4,
                "signed": True,
                "index_reg": "w0",
                "index_range": [0, 3],
                "concrete_state": {"x1": hex(table_base)},
            }
        )
        self.assertTrue(res["ok"])
        self.assertTrue(res["proved_complete"])
        self.assertEqual(len(res["cases"]), 4)
        expected = [hex((table_base + off) & 0xFFFFFFFFFFFFFFFF) for off in offsets]
        self.assertEqual(res["resolved_targets"], expected)


class TestSolveConstraints(unittest.TestCase):
    def test_multi_solution_and_helpers(self) -> None:
        res = engine.solve_constraints(
            {
                "vars": {"x": 32, "y": 32},
                "constraints": ["x + y == 10", "ult(x, 4)", "ugt(y, 5)"],
                "max_solutions": 6,
            }
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["verdict"], "SAT")
        self.assertEqual(res["count"], 4)
        xs = sorted(int(s["x"], 16) for s in res["solutions"])
        self.assertEqual(xs, [0, 1, 2, 3])


class TestUDSWorkerHTTP(unittest.TestCase):
    def test_health_and_run_over_uds(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            sock_path = str(Path(tmpdir) / "worker-test.sock")
            srv = worker.SymExecUnixServer(sock_path, worker.SymExecRequestHandler)
            th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            th.start()
            try:
                # GET /health
                conn = _UnixHTTPConnection(sock_path)
                conn.request("GET", "/health")
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data["status"], "ok")
                self.assertEqual(data["engine"], "z3+capstone+sympy")
                self.assertIn("simplify_mba", data["actions"])
                conn.close()

                # POST /run (nested payload)
                conn = _UnixHTTPConnection(sock_path)
                body = json.dumps({"action": "simplify_mba", "payload": {"expr": "~(~x | ~y)", "bitwidth": 32}}).encode()
                conn.request("POST", "/run", body=body, headers={"Content-Type": "application/json", "Content-Length": str(len(body))})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(data["ok"])
                self.assertEqual(data["simplified"], "x & y")
                conn.close()

                # POST /run (flat payload)
                conn = _UnixHTTPConnection(sock_path)
                body = json.dumps({"action": "solve_constraints", "vars": ["a"], "constraints": ["a * 3 == 21"], "bitwidth": 32}).encode()
                conn.request("POST", "/run", body=body, headers={"Content-Type": "application/json", "Content-Length": str(len(body))})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data["verdict"], "SAT")
                self.assertEqual(int(data["solutions"][0]["a"], 16), 7)
                conn.close()

                # POST /run (bad action -> 400)
                conn = _UnixHTTPConnection(sock_path)
                body = json.dumps({"action": "nope"}).encode()
                conn.request("POST", "/run", body=body, headers={"Content-Type": "application/json", "Content-Length": str(len(body))})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 400)
                conn.close()
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
