"""Unit tests for the deterministic stop-loss / falsification engine."""

from __future__ import annotations

import json
import random
import time

import pytest

from ghidra_mcp.falsify import (
    DEFAULT_GF256_POLY,
    FalsifyVerdict,
    Verdict,
    _gf256_mul_slow,
    falsify_blob,
    falsify_constant,
    falsify_input_dependency,
    gf256_inv,
    gf256_mul,
    gf256_tables,
    solve_gf256_linear_system,
)


def _mat_vec_mul_gf256(
    matrix_a: list[list[int]],
    vec_x: list[int],
    *,
    poly: int = DEFAULT_GF256_POLY,
) -> list[int]:
    out: list[int] = []
    for row in matrix_a:
        acc = 0
        for a, x in zip(row, vec_x, strict=True):
            acc ^= gf256_mul(a, x, poly=poly)
        out.append(acc)
    return out


class TestVerdictEnum:
    def test_standardized_verdicts_and_json_serialization(self) -> None:
        required = {
            "RESOLVED",
            "STATIC_DEAD_BLOB",
            "RUNTIME_ONLY",
            "INPUT_DEPENDENT",
            "UNDERDETERMINED",
            "INCONSISTENT",
            "REFERENCED",
            "LOW_ENTROPY_DATA",
        }
        assert required.issubset({v.value for v in FalsifyVerdict})
        assert Verdict is FalsifyVerdict
        assert FalsifyVerdict.RESOLVED == "RESOLVED"
        payload = json.dumps({"verdict": FalsifyVerdict.STATIC_DEAD_BLOB})
        assert json.loads(payload) == {"verdict": "STATIC_DEAD_BLOB"}


class TestGF256Arithmetic:
    @pytest.mark.parametrize("poly", [0x11B, 0x11D, 0x12B, 0x165])
    def test_tables_inverses_and_mul_match_reference(self, poly: int) -> None:
        exp_t, log_t, inv_t, gen = gf256_tables(poly)
        assert len(exp_t) == 512
        assert len(log_t) == 256
        assert len(inv_t) == 256
        assert log_t[0] == -1
        assert inv_t[0] == 0
        assert 2 <= gen <= 255

        # AES 0x11B must not use 0x02 (order 51); smallest primitive generator is 0x03.
        if poly == 0x11B:
            assert gen == 3
        elif poly == 0x11D:
            assert gen == 2

        # Every non-zero element has a unique inverse: a * inv(a) == 1.
        for a in range(1, 256):
            inv_a = gf256_inv(a, poly=poly)
            assert gf256_mul(a, inv_a, poly=poly) == 1
            assert _gf256_mul_slow(a, inv_a, poly) == 1

    def test_exhaustive_aes_multiplication_matches_slow(self) -> None:
        # Verify all 256 x 256 products against carryless multiplication mod 0x11B.
        for a in range(256):
            for b in range(256):
                assert gf256_mul(a, b, poly=0x11B) == _gf256_mul_slow(a, b, 0x11B)

    def test_invalid_polynomials_rejected(self) -> None:
        for bad_poly in (0x00, 0x1B, 0x100, 0x101, 0x11A, 0x200, True):
            with pytest.raises(ValueError):
                gf256_tables(bad_poly)  # type: ignore[arg-type]


class TestSolveGF256LinearSystem:
    def test_full_rank_unique_recovery(self) -> None:
        rng = random.Random(20260401)
        n = 32
        secret = [rng.randrange(256) for _ in range(n)]

        # Build an invertible matrix: random lower-triangular with 1s on diagonal
        # multiplied by random upper-triangular with non-zero diagonal.
        lower = [[1 if i == j else (rng.randrange(256) if j < i else 0) for j in range(n)] for i in range(n)]
        upper = [
            [rng.randrange(1, 256) if i == j else (rng.randrange(256) if j > i else 0) for j in range(n)]
            for i in range(n)
        ]
        matrix_a = [[0] * n for _ in range(n)]
        for i in range(n):
            for k in range(n):
                lik = lower[i][k]
                if lik == 0:
                    continue
                for j in range(n):
                    ukj = upper[k][j]
                    if ukj:
                        matrix_a[i][j] ^= gf256_mul(lik, ukj)

        vector_b = _mat_vec_mul_gf256(matrix_a, secret)
        res = solve_gf256_linear_system(matrix_a, vector_b)

        assert res["verdict"] == FalsifyVerdict.RESOLVED
        assert res["stop_loss"] is False
        assert res["rank"] == n
        assert res["num_vars"] == n
        assert res["nullity"] == 0
        assert res["min_additional_equations_needed"] == 0
        assert res["free_columns"] == []
        assert res["solution"] == secret

    def test_overdetermined_consistent_system_resolves(self) -> None:
        rng = random.Random(42)
        n = 16
        secret = [rng.randrange(256) for _ in range(n)]
        # Identity block + 10 random linear combinations -> 26 equations, rank 16.
        matrix_a = [[1 if i == j else 0 for j in range(n)] for i in range(n)]
        for _ in range(10):
            matrix_a.append([rng.randrange(256) for _ in range(n)])
        vector_b = _mat_vec_mul_gf256(matrix_a, secret)

        res = solve_gf256_linear_system(matrix_a, vector_b)
        assert res["verdict"] == FalsifyVerdict.RESOLVED
        assert res["rank"] == n
        assert res["num_equations"] == 26
        assert res["nullity"] == 0
        assert res["solution"] == secret

    def test_162_var_underdetermined_system_exact_rank_and_nullity(self) -> None:
        rng = random.Random(162162)
        num_vars = 162
        target_rank = 120
        expected_nullity = num_vars - target_rank  # 42
        secret = [rng.randrange(256) for _ in range(num_vars)]

        # Construct 120 guaranteed linearly independent rows (unit pivot on cols 0..119
        # plus random coefficients on free cols 120..161).
        base_rows: list[list[int]] = []
        for i in range(target_rank):
            row = [0] * num_vars
            row[i] = rng.randrange(1, 256)
            for j in range(i + 1, num_vars):
                row[j] = rng.randrange(256)
            base_rows.append(row)

        # Add 20 redundant linear combinations so num_equations (140) > rank (120).
        matrix_a = list(base_rows)
        for _ in range(20):
            comb = [0] * num_vars
            chosen = rng.sample(range(target_rank), k=5)
            for idx in chosen:
                coeff = rng.randrange(1, 256)
                src = base_rows[idx]
                for c in range(num_vars):
                    if src[c]:
                        comb[c] ^= gf256_mul(coeff, src[c])
            matrix_a.append(comb)

        rng.shuffle(matrix_a)
        vector_b = _mat_vec_mul_gf256(matrix_a, secret)

        t0 = time.perf_counter()
        res = solve_gf256_linear_system(matrix_a, vector_b)
        elapsed = time.perf_counter() - t0

        assert res["verdict"] == FalsifyVerdict.UNDERDETERMINED
        assert res["stop_loss"] is True
        assert res["rank"] == target_rank
        assert res["num_vars"] == num_vars
        assert res["num_equations"] == 140
        assert res["nullity"] == expected_nullity
        assert res["min_additional_equations_needed"] == expected_nullity
        assert res["solution"] is None  # Must never guess structural priors
        assert len(res["free_columns"]) == expected_nullity
        assert res["free_columns"] == list(range(target_rank, num_vars))
        assert elapsed < 2.0

    def test_inconsistent_system_detected(self) -> None:
        # Row 0: x0 + x1 = 5
        # Row 1: 2*x0 + 2*x1 = 0x0A ^ 1  (contradicts 2 * 5 = 0x0A in GF(256))
        matrix_a = [
            [1, 1, 0],
            [2, 2, 0],
            [0, 0, 1],
        ]
        vector_b = [5, gf256_mul(2, 5) ^ 1, 9]

        res = solve_gf256_linear_system(matrix_a, vector_b)
        assert res["verdict"] == FalsifyVerdict.INCONSISTENT
        assert res["stop_loss"] is True
        assert res["solution"] is None
        assert res["inconsistent_rows"] == 1
        assert res["rank"] == 2
        assert res["num_vars"] == 3

    def test_alternative_poly_solve(self) -> None:
        poly = 0x11D
        secret = [0x12, 0x34, 0x56, 0x78]
        matrix_a = [
            [0x02, 0x03, 0x01, 0x01],
            [0x01, 0x02, 0x03, 0x01],
            [0x01, 0x01, 0x02, 0x03],
            [0x03, 0x01, 0x01, 0x02],
        ]
        vector_b = _mat_vec_mul_gf256(matrix_a, secret, poly=poly)
        res = solve_gf256_linear_system(matrix_a, vector_b, poly=poly)
        assert res["verdict"] == FalsifyVerdict.RESOLVED
        assert res["poly"] == "0x11d"
        assert res["solution"] == secret

    def test_input_validation(self) -> None:
        with pytest.raises(ValueError):
            solve_gf256_linear_system([], [])
        with pytest.raises(ValueError):
            solve_gf256_linear_system([[1, 2]], [1, 2])
        with pytest.raises(ValueError):
            solve_gf256_linear_system([[1, 2], [3]], [1, 2])
        with pytest.raises(ValueError):
            solve_gf256_linear_system([[256]], [1])
        with pytest.raises(ValueError):
            solve_gf256_linear_system([[1]], [-1])
        with pytest.raises(ValueError):
            solve_gf256_linear_system([[True]], [1])  # type: ignore[list-item]


class TestFalsifyBlob:
    def test_128b_random_dead_blob(self) -> None:
        rng = random.Random(128128)
        blob = bytes(rng.randrange(256) for _ in range(128))
        res = falsify_blob(
            blob,
            address="0x0040a000",
            direct_xrefs=0,
            nearby_xrefs=0,
            magic_refs=0,
            init_writes=0,
        )
        assert res["verdict"] == FalsifyVerdict.STATIC_DEAD_BLOB
        assert res["stop_loss"] is True
        assert res["size"] == 128
        assert 5.5 <= res["entropy"] <= 7.0
        assert res["normalized_entropy"] >= 0.85
        assert res["chi_square"] <= 500.0
        assert res["total_refs"] == 0
        assert "0x0040a000" in res["recommendation"]

    def test_1024b_random_dead_blob(self) -> None:
        rng = random.Random(1024)
        blob = bytes(rng.randrange(256) for _ in range(1024))
        res = falsify_blob(blob, address="0x00500000")
        assert res["verdict"] == FalsifyVerdict.STATIC_DEAD_BLOB
        assert res["stop_loss"] is True
        assert res["entropy"] > 7.5

    @pytest.mark.parametrize(
        "ref_kwargs",
        [
            {"direct_xrefs": 1},
            {"nearby_xrefs": 2},
            {"magic_refs": 1},
            {"init_writes": 3},
        ],
    )
    def test_128b_random_referenced_blob(self, ref_kwargs: dict[str, int]) -> None:
        rng = random.Random(128128)
        blob = bytes(rng.randrange(256) for _ in range(128))
        res = falsify_blob(blob, address="0x0040a080", **ref_kwargs)
        assert res["verdict"] == FalsifyVerdict.REFERENCED
        assert res["stop_loss"] is False
        assert res["total_refs"] == sum(ref_kwargs.values())

    def test_low_entropy_zero_and_ascii_blobs(self) -> None:
        zero_res = falsify_blob(b"\x00" * 128, address="0x0040b000")
        assert zero_res["verdict"] == FalsifyVerdict.LOW_ENTROPY_DATA
        assert zero_res["stop_loss"] is False
        assert zero_res["entropy"] == 0.0
        assert zero_res["zero_ratio"] == 1.0

        ascii_blob = b"GET /api/v1/health HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\n" * 2
        ascii_res = falsify_blob(ascii_blob, address="0x0040b100")
        assert ascii_res["verdict"] == FalsifyVerdict.LOW_ENTROPY_DATA
        assert ascii_res["printable_ratio"] == 1.0

        empty_res = falsify_blob(b"", address="0x0040b200")
        assert empty_res["verdict"] == FalsifyVerdict.LOW_ENTROPY_DATA
        assert empty_res["size"] == 0

    def test_blob_validation(self) -> None:
        with pytest.raises(ValueError):
            falsify_blob(b"abcd", address="0x1000", direct_xrefs=-1)
        with pytest.raises(TypeError):
            falsify_blob("not-bytes", address="0x1000")  # type: ignore[arg-type]


class TestFalsifyConstant:
    def test_runtime_only_when_all_channels_zero(self) -> None:
        res = falsify_constant(
            0xDEADBEEF,
            raw_hits=0,
            split_imm_hits=0,
            hash_hits=0,
            search_scope="executable+data",
        )
        assert res["verdict"] == FalsifyVerdict.RUNTIME_ONLY
        assert res["stop_loss"] is True
        assert res["value"] == "0xdeadbeef"
        assert res["numeric_value"] == 0xDEADBEEF
        assert res["total_hits"] == 0
        assert res["hit_sources"] == []
        assert "raw_u32_le" in res["checked_encodings"]
        assert "raw_u64_be" in res["checked_encodings"]
        assert any("MOVZ" in enc for enc in res["checked_encodings"])
        assert "hash_lookup_tables" in res["checked_encodings"]

    def test_resolved_when_any_channel_hits(self) -> None:
        res_raw = falsify_constant("0x1337", raw_hits=2, split_imm_hits=0)
        assert res_raw["verdict"] == FalsifyVerdict.RESOLVED
        assert res_raw["stop_loss"] is False
        assert res_raw["numeric_value"] == 0x1337
        assert res_raw["hit_sources"] == ["raw"]

        res_split = falsify_constant("OP_DISPATCH_42", raw_hits=0, split_imm_hits=1, hash_hits=3)
        assert res_split["verdict"] == FalsifyVerdict.RESOLVED
        assert res_split["numeric_value"] is None
        assert res_split["total_hits"] == 4
        assert res_split["hit_sources"] == ["split_imm", "hash"]

    def test_constant_validation(self) -> None:
        with pytest.raises(ValueError):
            falsify_constant("", raw_hits=0, split_imm_hits=0)
        with pytest.raises(ValueError):
            falsify_constant(True, raw_hits=0, split_imm_hits=0)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            falsify_constant(0x10, raw_hits=-1, split_imm_hits=0)


class TestFalsifyInputDependency:
    def test_taint_sources_produce_input_dependent(self) -> None:
        res = falsify_input_dependency(
            ["syscall:getrandom", "JNIEnv->GetByteArrayElements"],
            address="0x00123400",
            context="key derivation",
        )
        assert res["verdict"] == FalsifyVerdict.INPUT_DEPENDENT
        assert res["stop_loss"] is True
        assert len(res["taint_sources"]) == 2

    def test_no_taint_sources_resolved(self) -> None:
        res = falsify_input_dependency([])
        assert res["verdict"] == FalsifyVerdict.RESOLVED
        assert res["stop_loss"] is False
