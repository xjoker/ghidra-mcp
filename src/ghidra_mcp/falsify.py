"""Deterministic stop-loss and falsification engine for static reverse engineering."""

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum
from functools import lru_cache
import math
from typing import Any

DEFAULT_GF256_POLY = 0x11B
_CHECKED_CONSTANT_ENCODINGS: tuple[str, ...] = (
    "raw_u32_le", "raw_u32_be", "raw_u64_le", "raw_u64_be",
    "arm64_split_imm (MOVZ/MOVN+MOVK/CMN/ALU)", "hash_lookup_tables",
)
_MIN_DEAD_BLOB_SIZE = 16


class FalsifyVerdict(StrEnum):
    RESOLVED = "RESOLVED"
    STATIC_DEAD_BLOB = "STATIC_DEAD_BLOB"
    RUNTIME_ONLY = "RUNTIME_ONLY"
    INPUT_DEPENDENT = "INPUT_DEPENDENT"
    UNDERDETERMINED = "UNDERDETERMINED"
    INCONSISTENT = "INCONSISTENT"
    REFERENCED = "REFERENCED"
    LOW_ENTROPY_DATA = "LOW_ENTROPY_DATA"


Verdict = FalsifyVerdict


def _check_int(value: Any, name: str, lo: int = 0, hi: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < lo or (hi is not None and value > hi):
        raise ValueError(f"{name} must be an integer ({f'{lo}..{hi}' if hi is not None else f'>= {lo}'}), got {value!r}")
    return value


def _is_irreducible_deg8(poly: int) -> bool:
    if not (0x100 <= poly <= 0x1FF) or not (poly & 1):
        return False
    for factor in range(2, 0x20):
        deg_div, rem = factor.bit_length() - 1, poly
        while rem.bit_length() - 1 >= deg_div:
            rem ^= factor << (rem.bit_length() - 1 - deg_div)
        if rem == 0:
            return False
    return True


def _gf256_mul_slow(a: int, b: int, poly: int) -> int:
    res, x, y = 0, a, b
    while y:
        if y & 1:
            res ^= x
        x <<= 1
        if x & 0x100:
            x ^= poly
        y >>= 1
    return res & 0xFF


@lru_cache(maxsize=32)
def gf256_tables(poly: int = DEFAULT_GF256_POLY) -> tuple[tuple[int, ...], tuple[int, ...], tuple[int, ...], int]:
    if isinstance(poly, bool) or not isinstance(poly, int):
        raise ValueError(f"poly must be an int, got {type(poly).__name__}")
    if not _is_irreducible_deg8(poly):
        raise ValueError(f"poly 0x{poly:x} is not an irreducible degree-8 polynomial over GF(2)")
    generator, exp_base = 0, []
    for cand in range(2, 256):
        val, seen, seq, ok = 1, [False] * 256, [0] * 255, True
        for i in range(255):
            if seen[val]:
                ok = False
                break
            seen[val], seq[i] = True, val
            val = _gf256_mul_slow(val, cand, poly)
        if ok and val == 1:
            generator, exp_base = cand, seq
            break
    if generator == 0:  # pragma: no cover
        raise ValueError(f"No primitive generator found for poly 0x{poly:x}")
    exp_table = [exp_base[i % 255] for i in range(512)]
    log_table = [-1] * 256
    for idx, val in enumerate(exp_base):
        log_table[val] = idx
    inv_table = [0, 1] + [exp_table[255 - log_table[v]] for v in range(2, 256)]
    return tuple(exp_table), tuple(log_table), tuple(inv_table), generator


def gf256_mul(a: int, b: int, *, poly: int = DEFAULT_GF256_POLY) -> int:
    if not (0 <= a <= 0xFF and 0 <= b <= 0xFF):
        raise ValueError("GF(256) operands must be integers in range 0..255")
    if a == 0 or b == 0:
        return 0
    exp_t, log_t, _, _ = gf256_tables(poly)
    return exp_t[log_t[a] + log_t[b]]


def gf256_inv(a: int, *, poly: int = DEFAULT_GF256_POLY) -> int:
    if not (1 <= a <= 0xFF):
        raise ValueError("GF(256) inverse requires an integer in range 1..255")
    return gf256_tables(poly)[2][a]


def solve_gf256_linear_system(
    matrix_a: Sequence[Sequence[int]], vector_b: Sequence[int], *, poly: int = DEFAULT_GF256_POLY,
) -> dict[str, Any]:
    """Solve ``A * x = b`` over GF(256) via exact Gauss-Jordan elimination."""
    exp_t, log_t, inv_t, generator = gf256_tables(poly)
    num_equations = len(matrix_a)
    if not num_equations:
        raise ValueError("matrix_a must contain at least one equation")
    if len(vector_b) != num_equations:
        raise ValueError(f"vector_b length ({len(vector_b)}) must match matrix_a rows ({num_equations})")
    num_vars = len(matrix_a[0])
    if not num_vars:
        raise ValueError("matrix_a rows must contain at least one variable")

    aug: list[list[int]] = []
    for r, row in enumerate(matrix_a):
        if len(row) != num_vars:
            raise ValueError(f"matrix_a row {r} has length {len(row)}, expected {num_vars}")
        aug.append([_check_int(v, f"matrix_a[{r}][{c}]", 0, 0xFF) for c, v in enumerate(row)]
                   + [_check_int(vector_b[r], f"vector_b[{r}]", 0, 0xFF)])

    pivot_row, pivot_cols, rhs_col = 0, [], num_vars
    for col in range(num_vars):
        if pivot_row >= num_equations:
            break
        found = next((r for r in range(pivot_row, num_equations) if aug[r][col]), -1)
        if found == -1:
            continue
        if found != pivot_row:
            aug[pivot_row], aug[found] = aug[found], aug[pivot_row]
        piv_arr, piv_val = aug[pivot_row], aug[pivot_row][col]
        if piv_val != 1:
            log_inv = log_t[inv_t[piv_val]]
            piv_arr[col] = 1
            for c in range(col + 1, rhs_col + 1):
                if (v := piv_arr[c]):
                    piv_arr[c] = exp_t[log_inv + log_t[v]]
        for r in range(num_equations):
            if r == pivot_row or not (factor := aug[r][col]):
                continue
            target_arr, log_f = aug[r], log_t[factor]
            target_arr[col] = 0
            for c in range(col + 1, rhs_col + 1):
                if (pv := piv_arr[c]):
                    target_arr[c] ^= exp_t[log_f + log_t[pv]]
        pivot_cols.append(col)
        pivot_row += 1

    rank = len(pivot_cols)
    nullity = num_vars - rank
    pivot_set = set(pivot_cols)
    free_columns = [c for c in range(num_vars) if c not in pivot_set]
    inconsistent = sum(1 for r in range(rank, num_equations) if aug[r][rhs_col])
    base: dict[str, Any] = {
        "rank": rank, "num_vars": num_vars, "num_equations": num_equations,
        "nullity": nullity, "pivot_columns": pivot_cols, "free_columns": free_columns,
        "poly": f"0x{poly:x}", "generator": generator,
    }
    if inconsistent:
        return {
            **base, "verdict": FalsifyVerdict.INCONSISTENT, "stop_loss": True,
            "min_additional_equations_needed": 0, "solution": None, "inconsistent_rows": inconsistent,
            "recommendation": f"Linear system over GF(256) (poly=0x{poly:x}) is inconsistent ({inconsistent} contradictory row(s) of form 0 = nonzero). Stop solving under this linear model and verify equation extraction, field polynomial, or non-linear terms.",
        }
    if nullity == 0:
        return {
            **base, "verdict": FalsifyVerdict.RESOLVED, "stop_loss": False,
            "min_additional_equations_needed": 0, "free_columns": [],
            "solution": [aug[i][rhs_col] for i in range(num_vars)],
            "recommendation": "Unique solution recovered over GF(256).",
        }
    return {
        **base, "verdict": FalsifyVerdict.UNDERDETERMINED, "stop_loss": True,
        "min_additional_equations_needed": nullity, "solution": None,
        "recommendation": f"Linear system over GF(256) is rank-deficient (rank={rank} < num_vars={num_vars}, nullity={nullity}). Collect at least {nullity} additional linearly independent equations before attempting recovery; do NOT guess structural priors.",
    }


def falsify_blob(
    data: bytes, *, address: str, direct_xrefs: int = 0, nearby_xrefs: int = 0,
    magic_refs: int = 0, init_writes: int = 0, unmeasured_channels: Sequence[str] = (),
) -> dict[str, Any]:
    """Falsify whether a binary blob is statically reachable or a dead high-entropy blob."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"data must be bytes-like, got {type(data).__name__}")
    raw = bytes(data)
    refs = {k: _check_int(v, k) for k, v in (
        ("direct_xrefs", direct_xrefs), ("nearby_xrefs", nearby_xrefs),
        ("magic_refs", magic_refs), ("init_writes", init_writes),
    )}
    size, unique_bytes = len(raw), 0
    entropy = max_ent = norm_ent = chi_sq = zero_r = print_r = 0.0
    if size:
        counts = [0] * 256
        for b in raw:
            counts[b] += 1
        expected, printable = size / 256.0, 0
        for bv, cnt in enumerate(counts):
            chi_sq += ((cnt - expected) ** 2) / expected
            if cnt:
                unique_bytes += 1
                p = cnt / size
                entropy -= p * math.log2(p)
                if 0x20 <= bv <= 0x7E or bv in (0x09, 0x0A, 0x0D):
                    printable += cnt
        max_ent = math.log2(min(size, 256)) if size > 1 else 0.0
        norm_ent = entropy / max_ent if max_ent > 0.0 else 0.0
        zero_r, print_r = counts[0] / size, printable / size

    total_refs = sum(refs.values())
    is_high = size >= _MIN_DEAD_BLOB_SIZE and (
        entropy >= 7.0 or (entropy >= 5.5 and norm_ent >= 0.85 and chi_sq <= 500.0)
    )
    metrics = {
        "entropy": round(entropy, 6), "normalized_entropy": round(norm_ent, 6),
        "chi_square": round(chi_sq, 6), "zero_ratio": round(zero_r, 6), "printable_ratio": round(print_r, 6),
    }
    unmeasured = tuple(dict.fromkeys(str(c).strip() for c in unmeasured_channels if str(c).strip()))
    evidence = {
        "address": address, "size": size, "unique_bytes": unique_bytes,
        "max_possible_entropy": round(max_ent, 6), **metrics, **refs,
        "total_refs": total_refs, "high_entropy": is_high,
        **({"unmeasured_channels": list(unmeasured)} if unmeasured else {}),
    }
    if total_refs > 0:
        channels = ", ".join(k for k, v in refs.items() if v > 0)
        verdict, stop_loss = FalsifyVerdict.REFERENCED, False
        rec = f"Blob at {address} ({size}B, H={entropy:.2f}) has {total_refs} static reference(s) via {channels}; continue static tracing from those reference sites."
    elif is_high and unmeasured:
        verdict, stop_loss = FalsifyVerdict.UNDERDETERMINED, False
        rec = f"No references found for {address} ({size}B, H={entropy:.2f}), but these channels were not measured: {', '.join(unmeasured)}."
    elif is_high:
        verdict, stop_loss = FalsifyVerdict.STATIC_DEAD_BLOB, True
        rec = f"Stop static search for {address} ({size}B, H={entropy:.2f}/{max_ent:.2f}, chi2={chi_sq:.1f}): 0 direct xrefs, 0 nearby page/struct-base xrefs, 0 magic-table hits, and 0 init writes. Blob is statically unreachable (likely runtime-delivered payload/wasm or dead high-entropy data)."
    else:
        verdict, stop_loss = FalsifyVerdict.LOW_ENTROPY_DATA, False
        rec = f"Blob at {address} ({size}B, H={entropy:.2f}, zero_ratio={zero_r:.2f}, printable_ratio={print_r:.2f}) has 0 references and low/structured entropy; treat as non-opaque data/padding rather than an encrypted payload."
    return {
        "verdict": verdict, "stop_loss": stop_loss, "address": address, "size": size,
        **metrics, "total_refs": total_refs, "evidence": evidence, "recommendation": rec,
    }


def falsify_constant(
    value: str | int, *, raw_hits: int, split_imm_hits: int, hash_hits: int = 0,
    search_scope: str = "executable+data", incomplete_reasons: Sequence[str] = (),
) -> dict[str, Any]:
    """Falsify whether a constant/opcode exists statically or is runtime-only."""
    if isinstance(value, bool):
        raise ValueError("value must not be a boolean")
    if isinstance(value, int):
        value_display, numeric_value = hex(value), value
    elif isinstance(value, str):
        value_display = value.strip()
        if not value_display:
            raise ValueError("value must not be empty")
        try:
            numeric_value = int(value_display, 0)
        except ValueError:
            numeric_value = None
    else:
        raise ValueError(f"Unsupported constant value type: {type(value).__name__}")

    counts = {k: _check_int(v, k) for k, v in (
        ("raw_hits", raw_hits), ("split_imm_hits", split_imm_hits), ("hash_hits", hash_hits),
    )}
    total_hits = sum(counts.values())
    hit_sources = [lbl for lbl, key in (("raw", "raw_hits"), ("split_imm", "split_imm_hits"), ("hash", "hash_hits")) if counts[key] > 0]
    incomplete = tuple(dict.fromkeys(str(r).strip() for r in incomplete_reasons if str(r).strip()))
    evidence = {
        "value": value_display, "numeric_value": numeric_value, "search_scope": search_scope,
        **counts, "total_hits": total_hits, "hit_sources": hit_sources,
        "checked_encodings": list(_CHECKED_CONSTANT_ENCODINGS),
        **({"incomplete_reasons": list(incomplete)} if incomplete else {}),
    }
    if total_hits > 0:
        verdict, stop_loss = FalsifyVerdict.RESOLVED, False
        rec = f"Constant {value_display} resolved statically with {total_hits} hit(s) in {search_scope} via {', '.join(hit_sources)}."
    elif incomplete:
        verdict, stop_loss = FalsifyVerdict.UNDERDETERMINED, False
        rec = f"0 hits for {value_display} in {search_scope}, but the scan was incomplete: {', '.join(incomplete)}."
    else:
        verdict, stop_loss = FalsifyVerdict.RUNTIME_ONLY, True
        rec = f"Stop static search for {value_display}: 0 hits in {search_scope} across {', '.join(_CHECKED_CONSTANT_ENCODINGS)}. Constant/opcode is synthesized dynamically or supplied externally at runtime."
    return {
        "verdict": verdict, "stop_loss": stop_loss, **evidence,
        "checked_encodings": list(_CHECKED_CONSTANT_ENCODINGS), "evidence": evidence, "recommendation": rec,
    }


def falsify_input_dependency(
    taint_sources: Sequence[str], *, address: str = "", context: str = "",
) -> dict[str, Any]:
    """Emit ``INPUT_DEPENDENT`` stop-loss verdict when analysis hits external tainted inputs."""
    cleaned = [s.strip() for s in taint_sources if isinstance(s, str) and s.strip()]
    if not cleaned:
        return {
            "verdict": FalsifyVerdict.RESOLVED, "stop_loss": False, "address": address,
            "taint_sources": [], "context": context,
            "recommendation": "No external taint sources encountered; value is statically closed.",
        }
    loc = f" at {address}" if address else ""
    return {
        "verdict": FalsifyVerdict.INPUT_DEPENDENT, "stop_loss": True, "address": address,
        "taint_sources": cleaned, "context": context,
        "recommendation": f"Stop static recovery{loc}: analysis reached external tainted input(s) ({', '.join(cleaned)}). Capture runtime trace or concrete input instead.",
    }


__all__ = [
    "DEFAULT_GF256_POLY", "FalsifyVerdict", "Verdict", "falsify_blob", "falsify_constant",
    "falsify_input_dependency", "gf256_inv", "gf256_mul", "gf256_tables", "solve_gf256_linear_system",
]
