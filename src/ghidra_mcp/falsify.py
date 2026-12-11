"""Deterministic stop-loss and falsification engine for static reverse engineering.

Provides standardized verdicts and mathematical falsifiers so analysis agents
know immediately when to stop static searching instead of hallucinating priors:

- ``solve_gf256_linear_system``: exact pure-Python GF(256) Gauss-Jordan solver
  reporting ``RESOLVED``, ``UNDERDETERMINED`` (with exact rank/nullity/free
  columns and zero guessed priors), or ``INCONSISTENT``.
- ``falsify_blob``: Shannon entropy + Pearson chi-square uniformity + xref
  reachability falsifier distinguishing ``STATIC_DEAD_BLOB``, ``REFERENCED``,
  and ``LOW_ENTROPY_DATA``.
- ``falsify_constant``: multi-encoding constant/opcode non-existence falsifier
  distinguishing ``RESOLVED`` vs ``RUNTIME_ONLY``.
- ``falsify_input_dependency``: external taint-boundary falsifier producing
  ``INPUT_DEPENDENT`` when analysis hits syscall/JNIEnv/network/random sources.
"""

from __future__ import annotations

from collections.abc import Sequence
from enum import StrEnum
from functools import lru_cache
import math
from typing import Any

# Default AES irreducible polynomial x^8 + x^4 + x^3 + x + 1
DEFAULT_GF256_POLY = 0x11B

_CHECKED_CONSTANT_ENCODINGS: tuple[str, ...] = (
    "raw_u32_le",
    "raw_u32_be",
    "raw_u64_le",
    "raw_u64_be",
    "arm64_split_imm (MOVZ/MOVN+MOVK/CMN/ALU)",
    "hash_lookup_tables",
)

# Minimum blob size (bytes) required to classify an unreferenced blob as high-entropy.
_MIN_DEAD_BLOB_SIZE = 16


class FalsifyVerdict(StrEnum):
    """Standardized stop-loss verdicts across all falsification engines."""

    RESOLVED = "RESOLVED"
    STATIC_DEAD_BLOB = "STATIC_DEAD_BLOB"
    RUNTIME_ONLY = "RUNTIME_ONLY"
    INPUT_DEPENDENT = "INPUT_DEPENDENT"
    UNDERDETERMINED = "UNDERDETERMINED"
    INCONSISTENT = "INCONSISTENT"
    REFERENCED = "REFERENCED"
    LOW_ENTROPY_DATA = "LOW_ENTROPY_DATA"


# Alias for ergonomic imports
Verdict = FalsifyVerdict


# ---------------------------------------------------------------------------
# Pure-Python GF(256) arithmetic with cached 256-entry exp/log/inv tables
# ---------------------------------------------------------------------------


def _gf2_poly_mod(dividend: int, divisor: int) -> int:
    """Return remainder of polynomial division over GF(2)."""

    deg_div = divisor.bit_length() - 1
    rem = dividend
    while rem.bit_length() - 1 >= deg_div:
        shift = (rem.bit_length() - 1) - deg_div
        rem ^= divisor << shift
    return rem


def _is_irreducible_deg8(poly: int) -> bool:
    """Check whether ``poly`` is an irreducible degree-8 polynomial over GF(2)."""

    if not (0x100 <= poly <= 0x1FF):
        return False
    if (poly & 1) == 0:
        return False
    # A degree-8 polynomial over GF(2) is irreducible iff it has no non-trivial
    # divisor of degree 1..4 (values 0b10 through 0b11111).
    for factor in range(2, 0x20):
        if _gf2_poly_mod(poly, factor) == 0:
            return False
    return True


def _gf256_mul_slow(a: int, b: int, poly: int) -> int:
    """Carryless multiplication in GF(256) modulo ``poly``."""

    res = 0
    x = a
    y = b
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
    """Build and cache ``(exp_table, log_table, inv_table, generator)`` for GF(256).

    ``exp_table`` has 512 entries (255-periodic) so ``exp_table[log_a + log_b]``
    avoids modulo arithmetic during tight elimination loops.
    ``log_table`` has 256 entries with ``log_table[0] == -1``.
    ``inv_table`` has 256 entries with ``inv_table[0] == 0``.
    """

    if isinstance(poly, bool) or not isinstance(poly, int):
        raise ValueError(f"poly must be an int, got {type(poly).__name__}")
    if not _is_irreducible_deg8(poly):
        raise ValueError(f"poly 0x{poly:x} is not an irreducible degree-8 polynomial over GF(2)")

    # Find the smallest primitive generator g of GF(256)* (order == 255).
    # Note: for AES poly 0x11B, g=2 has order 51, while g=3 has order 255.
    generator = 0
    exp_base: list[int] = []
    for candidate in range(2, 256):
        val = 1
        seen = [False] * 256
        seq: list[int] = [0] * 255
        is_primitive = True
        for i in range(255):
            if seen[val]:
                is_primitive = False
                break
            seen[val] = True
            seq[i] = val
            val = _gf256_mul_slow(val, candidate, poly)
        if is_primitive and val == 1:
            generator = candidate
            exp_base = seq
            break

    if generator == 0:  # pragma: no cover - mathematically impossible for irreducible deg-8 poly
        raise ValueError(f"No primitive generator found for poly 0x{poly:x}")

    # Double the 255-entry cycle to 512 entries for branchless log-sum indexing.
    exp_table = [exp_base[i % 255] for i in range(512)]
    log_table = [-1] * 256
    for idx, val in enumerate(exp_base):
        log_table[val] = idx

    inv_table = [0] * 256
    inv_table[1] = 1
    for val in range(2, 256):
        inv_table[val] = exp_table[255 - log_table[val]]

    return tuple(exp_table), tuple(log_table), tuple(inv_table), generator


def gf256_mul(a: int, b: int, *, poly: int = DEFAULT_GF256_POLY) -> int:
    """Multiply two GF(256) elements using cached exp/log tables."""

    if not (0 <= a <= 0xFF and 0 <= b <= 0xFF):
        raise ValueError("GF(256) operands must be integers in range 0..255")
    if a == 0 or b == 0:
        return 0
    exp_t, log_t, _, _ = gf256_tables(poly)
    return exp_t[log_t[a] + log_t[b]]


def gf256_inv(a: int, *, poly: int = DEFAULT_GF256_POLY) -> int:
    """Return multiplicative inverse of non-zero ``a`` in GF(256)."""

    if not (1 <= a <= 0xFF):
        raise ValueError("GF(256) inverse requires an integer in range 1..255")
    _, _, inv_t, _ = gf256_tables(poly)
    return inv_t[a]


def _validate_byte(value: Any, *, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (0 <= value <= 0xFF):
        raise ValueError(f"{name} must be an integer in range 0..255, got {value!r}")
    return value


def solve_gf256_linear_system(
    matrix_a: Sequence[Sequence[int]],
    vector_b: Sequence[int],
    *,
    poly: int = DEFAULT_GF256_POLY,
) -> dict[str, Any]:
    """Solve ``A * x = b`` over GF(256) via exact Gauss-Jordan elimination.

    Never guesses structural priors when rank-deficient: returns ``UNDERDETERMINED``
    with exact ``rank``, ``num_vars``, ``nullity``, ``min_additional_equations_needed``,
    and ``free_columns``.
    """

    exp_t, log_t, inv_t, generator = gf256_tables(poly)

    num_equations = len(matrix_a)
    if num_equations == 0:
        raise ValueError("matrix_a must contain at least one equation")
    if len(vector_b) != num_equations:
        raise ValueError(
            f"vector_b length ({len(vector_b)}) must match matrix_a rows ({num_equations})"
        )

    num_vars = len(matrix_a[0])
    if num_vars == 0:
        raise ValueError("matrix_a rows must contain at least one variable")

    # Build augmented matrix [A | b] with strict byte validation.
    aug: list[list[int]] = []
    for row_idx, row in enumerate(matrix_a):
        if len(row) != num_vars:
            raise ValueError(
                f"matrix_a row {row_idx} has length {len(row)}, expected {num_vars}"
            )
        aug_row = [_validate_byte(v, name=f"matrix_a[{row_idx}][{c}]") for c, v in enumerate(row)]
        aug_row.append(_validate_byte(vector_b[row_idx], name=f"vector_b[{row_idx}]"))
        aug.append(aug_row)

    # Gauss-Jordan elimination to Reduced Row Echelon Form (RREF).
    pivot_row = 0
    pivot_cols: list[int] = []
    rhs_col = num_vars

    for col in range(num_vars):
        if pivot_row >= num_equations:
            break

        # Locate a non-zero pivot in the current column at or below pivot_row.
        found_row = -1
        for r in range(pivot_row, num_equations):
            if aug[r][col] != 0:
                found_row = r
                break
        if found_row == -1:
            continue

        if found_row != pivot_row:
            aug[pivot_row], aug[found_row] = aug[found_row], aug[pivot_row]

        piv_arr = aug[pivot_row]
        piv_val = piv_arr[col]
        if piv_val != 1:
            inv_piv = inv_t[piv_val]
            log_inv = log_t[inv_piv]
            piv_arr[col] = 1
            for c in range(col + 1, rhs_col + 1):
                v = piv_arr[c]
                if v:
                    piv_arr[c] = exp_t[log_inv + log_t[v]]

        # Eliminate this column from all other rows (above and below).
        for r in range(num_equations):
            if r == pivot_row:
                continue
            target_arr = aug[r]
            factor = target_arr[col]
            if factor == 0:
                continue
            log_f = log_t[factor]
            target_arr[col] = 0
            for c in range(col + 1, rhs_col + 1):
                pv = piv_arr[c]
                if pv:
                    target_arr[c] ^= exp_t[log_f + log_t[pv]]

        pivot_cols.append(col)
        pivot_row += 1

    rank = len(pivot_cols)
    nullity = num_vars - rank
    pivot_set = set(pivot_cols)
    free_columns = [c for c in range(num_vars) if c not in pivot_set]

    # Check for contradiction rows: [0, 0, ..., 0 | nonzero].
    inconsistent_rows = sum(1 for r in range(rank, num_equations) if aug[r][rhs_col] != 0)

    if inconsistent_rows > 0:
        return {
            "verdict": FalsifyVerdict.INCONSISTENT,
            "stop_loss": True,
            "rank": rank,
            "num_vars": num_vars,
            "num_equations": num_equations,
            "nullity": nullity,
            "min_additional_equations_needed": 0,
            "solution": None,
            "free_columns": free_columns,
            "pivot_columns": pivot_cols,
            "inconsistent_rows": inconsistent_rows,
            "poly": f"0x{poly:x}",
            "generator": generator,
            "recommendation": (
                f"Linear system over GF(256) (poly=0x{poly:x}) is inconsistent "
                f"({inconsistent_rows} contradictory row(s) of form 0 = nonzero). "
                "Stop solving under this linear model and verify equation extraction, "
                "field polynomial, or non-linear terms."
            ),
        }

    if nullity == 0:
        # Full column rank and consistent => unique solution.
        solution = [aug[i][rhs_col] for i in range(num_vars)]
        return {
            "verdict": FalsifyVerdict.RESOLVED,
            "stop_loss": False,
            "rank": rank,
            "num_vars": num_vars,
            "num_equations": num_equations,
            "nullity": 0,
            "min_additional_equations_needed": 0,
            "solution": solution,
            "free_columns": [],
            "pivot_columns": pivot_cols,
            "poly": f"0x{poly:x}",
            "generator": generator,
            "recommendation": "Unique solution recovered over GF(256).",
        }

    return {
        "verdict": FalsifyVerdict.UNDERDETERMINED,
        "stop_loss": True,
        "rank": rank,
        "num_vars": num_vars,
        "num_equations": num_equations,
        "nullity": nullity,
        "min_additional_equations_needed": nullity,
        "solution": None,
        "free_columns": free_columns,
        "pivot_columns": pivot_cols,
        "poly": f"0x{poly:x}",
        "generator": generator,
        "recommendation": (
            f"Linear system over GF(256) is rank-deficient (rank={rank} < num_vars={num_vars}, "
            f"nullity={nullity}). Collect at least {nullity} additional linearly independent "
            "equations before attempting recovery; do NOT guess structural priors."
        ),
    }


# ---------------------------------------------------------------------------
# Dead-blob statistical & reachability falsifier
# ---------------------------------------------------------------------------


def _validate_non_negative_int(value: int, *, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer, got {value!r}")
    return value


def _is_printable_ascii(byte_val: int) -> bool:
    return (0x20 <= byte_val <= 0x7E) or byte_val in (0x09, 0x0A, 0x0D)


def falsify_blob(
    data: bytes,
    *,
    address: str,
    direct_xrefs: int = 0,
    nearby_xrefs: int = 0,
    magic_refs: int = 0,
    init_writes: int = 0,
) -> dict[str, Any]:
    """Falsify whether a binary blob is statically reachable or a dead high-entropy blob.

    Computes Shannon entropy (0.0..8.0), size-normalized entropy, Pearson chi-square
    uniformity statistic, zero-byte ratio, and printable-ASCII ratio, then combines
    them with static reachability counts to produce an actionable verdict:

    - ``REFERENCED``: at least one direct, nearby, magic-table, or init-write reference.
    - ``STATIC_DEAD_BLOB``: zero references and high uniform entropy (stop static search).
    - ``LOW_ENTROPY_DATA``: zero references and low/structured entropy.
    """

    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"data must be bytes-like, got {type(data).__name__}")
    raw = bytes(data)

    direct_xrefs = _validate_non_negative_int(direct_xrefs, name="direct_xrefs")
    nearby_xrefs = _validate_non_negative_int(nearby_xrefs, name="nearby_xrefs")
    magic_refs = _validate_non_negative_int(magic_refs, name="magic_refs")
    init_writes = _validate_non_negative_int(init_writes, name="init_writes")

    size = len(raw)
    counts = [0] * 256
    for b in raw:
        counts[b] += 1

    if size == 0:
        entropy = 0.0
        max_possible_entropy = 0.0
        normalized_entropy = 0.0
        chi_square = 0.0
        zero_ratio = 0.0
        printable_ratio = 0.0
        unique_bytes = 0
    else:
        entropy = 0.0
        expected = size / 256.0
        chi_square = 0.0
        printable_count = 0
        unique_bytes = 0

        for byte_val, count in enumerate(counts):
            diff = count - expected
            chi_square += (diff * diff) / expected
            if count:
                unique_bytes += 1
                p = count / size
                entropy -= p * math.log2(p)
                if _is_printable_ascii(byte_val):
                    printable_count += count

        max_possible_entropy = math.log2(min(size, 256)) if size > 1 else 0.0
        normalized_entropy = (
            entropy / max_possible_entropy if max_possible_entropy > 0.0 else 0.0
        )
        zero_ratio = counts[0] / size
        printable_ratio = printable_count / size

    total_refs = direct_xrefs + nearby_xrefs + magic_refs + init_writes

    # Size-aware high-entropy criterion:
    # For N >= 256, max entropy is 8.0; for smaller blobs like 128B, the hard
    # mathematical ceiling is log2(128) = 7.0 (random 128B averages ~6.65 bits/byte
    # with Pearson chi-square ~255 +/- 23). Using normalized_entropy + chi-square
    # handles both small (e.g. 64B-128B) and large random/encrypted blobs accurately.
    is_high_entropy = size >= _MIN_DEAD_BLOB_SIZE and (
        entropy >= 7.0
        or (entropy >= 5.5 and normalized_entropy >= 0.85 and chi_square <= 500.0)
    )

    evidence = {
        "address": address,
        "size": size,
        "unique_bytes": unique_bytes,
        "entropy": round(entropy, 6),
        "max_possible_entropy": round(max_possible_entropy, 6),
        "normalized_entropy": round(normalized_entropy, 6),
        "chi_square": round(chi_square, 6),
        "zero_ratio": round(zero_ratio, 6),
        "printable_ratio": round(printable_ratio, 6),
        "direct_xrefs": direct_xrefs,
        "nearby_xrefs": nearby_xrefs,
        "magic_refs": magic_refs,
        "init_writes": init_writes,
        "total_refs": total_refs,
        "high_entropy": is_high_entropy,
    }

    if total_refs > 0:
        ref_channels = [
            name
            for name, cnt in (
                ("direct_xrefs", direct_xrefs),
                ("nearby_xrefs", nearby_xrefs),
                ("magic_refs", magic_refs),
                ("init_writes", init_writes),
            )
            if cnt > 0
        ]
        verdict = FalsifyVerdict.REFERENCED
        stop_loss = False
        recommendation = (
            f"Blob at {address} ({size}B, H={entropy:.2f}) has {total_refs} static "
            f"reference(s) via {', '.join(ref_channels)}; continue static tracing "
            "from those reference sites."
        )
    elif is_high_entropy:
        verdict = FalsifyVerdict.STATIC_DEAD_BLOB
        stop_loss = True
        recommendation = (
            f"Stop static search for {address} ({size}B, H={entropy:.2f}/"
            f"{max_possible_entropy:.2f}, chi2={chi_square:.1f}): 0 direct xrefs, "
            "0 nearby page/struct-base xrefs, 0 magic-table hits, and 0 init writes. "
            "Blob is statically unreachable (likely runtime-delivered payload/wasm "
            "or dead high-entropy data)."
        )
    else:
        verdict = FalsifyVerdict.LOW_ENTROPY_DATA
        stop_loss = False
        recommendation = (
            f"Blob at {address} ({size}B, H={entropy:.2f}, zero_ratio={zero_ratio:.2f}, "
            f"printable_ratio={printable_ratio:.2f}) has 0 references and low/structured "
            "entropy; treat as non-opaque data/padding rather than an encrypted payload."
        )

    return {
        "verdict": verdict,
        "stop_loss": stop_loss,
        "address": address,
        "size": size,
        "entropy": round(entropy, 6),
        "normalized_entropy": round(normalized_entropy, 6),
        "chi_square": round(chi_square, 6),
        "zero_ratio": round(zero_ratio, 6),
        "printable_ratio": round(printable_ratio, 6),
        "total_refs": total_refs,
        "evidence": evidence,
        "recommendation": recommendation,
    }


# ---------------------------------------------------------------------------
# Constant / opcode non-existence falsifier
# ---------------------------------------------------------------------------


def _normalize_constant_value(value: str | int) -> tuple[str, int | None]:
    if isinstance(value, bool):
        raise ValueError("value must not be a boolean")
    if isinstance(value, int):
        return (hex(value), value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("value must not be empty")
        try:
            parsed = int(text, 0)
            return (text, parsed)
        except ValueError:
            return (text, None)
    raise ValueError(f"Unsupported constant value type: {type(value).__name__}")


def falsify_constant(
    value: str | int,
    *,
    raw_hits: int,
    split_imm_hits: int,
    hash_hits: int = 0,
    search_scope: str = "executable+data",
) -> dict[str, Any]:
    """Falsify whether a constant/opcode exists statically or is runtime-only.

    Returns ``RESOLVED`` when any encoding channel produced hits, or ``RUNTIME_ONLY``
    with explicit checked encodings and search scope so parallel agents stop
    static hunting immediately.
    """

    value_display, numeric_value = _normalize_constant_value(value)
    raw_hits = _validate_non_negative_int(raw_hits, name="raw_hits")
    split_imm_hits = _validate_non_negative_int(split_imm_hits, name="split_imm_hits")
    hash_hits = _validate_non_negative_int(hash_hits, name="hash_hits")

    total_hits = raw_hits + split_imm_hits + hash_hits
    hit_sources = [
        name
        for name, count in (
            ("raw", raw_hits),
            ("split_imm", split_imm_hits),
            ("hash", hash_hits),
        )
        if count > 0
    ]

    evidence = {
        "value": value_display,
        "numeric_value": numeric_value,
        "search_scope": search_scope,
        "raw_hits": raw_hits,
        "split_imm_hits": split_imm_hits,
        "hash_hits": hash_hits,
        "total_hits": total_hits,
        "hit_sources": hit_sources,
        "checked_encodings": list(_CHECKED_CONSTANT_ENCODINGS),
    }

    if total_hits > 0:
        verdict = FalsifyVerdict.RESOLVED
        stop_loss = False
        recommendation = (
            f"Constant {value_display} resolved statically with {total_hits} hit(s) "
            f"in {search_scope} via {', '.join(hit_sources)}."
        )
    else:
        verdict = FalsifyVerdict.RUNTIME_ONLY
        stop_loss = True
        recommendation = (
            f"Stop static search for {value_display}: 0 hits in {search_scope} across "
            f"{', '.join(_CHECKED_CONSTANT_ENCODINGS)}. Constant/opcode is synthesized "
            "dynamically or supplied externally at runtime."
        )

    return {
        "verdict": verdict,
        "stop_loss": stop_loss,
        "value": value_display,
        "numeric_value": numeric_value,
        "search_scope": search_scope,
        "total_hits": total_hits,
        "raw_hits": raw_hits,
        "split_imm_hits": split_imm_hits,
        "hash_hits": hash_hits,
        "hit_sources": hit_sources,
        "checked_encodings": list(_CHECKED_CONSTANT_ENCODINGS),
        "evidence": evidence,
        "recommendation": recommendation,
    }


def falsify_input_dependency(
    taint_sources: Sequence[str],
    *,
    address: str = "",
    context: str = "",
) -> dict[str, Any]:
    """Emit a standardized ``INPUT_DEPENDENT`` stop-loss verdict when static
    analysis or emulation reaches external tainted inputs (syscall, JNIEnv,
    network, random, etc.).
    """

    cleaned = [s.strip() for s in taint_sources if isinstance(s, str) and s.strip()]
    if not cleaned:
        return {
            "verdict": FalsifyVerdict.RESOLVED,
            "stop_loss": False,
            "address": address,
            "taint_sources": [],
            "context": context,
            "recommendation": "No external taint sources encountered; value is statically closed.",
        }

    loc = f" at {address}" if address else ""
    return {
        "verdict": FalsifyVerdict.INPUT_DEPENDENT,
        "stop_loss": True,
        "address": address,
        "taint_sources": cleaned,
        "context": context,
        "recommendation": (
            f"Stop static recovery{loc}: analysis reached external tainted input(s) "
            f"({', '.join(cleaned)}). Capture runtime trace or concrete input instead."
        ),
    }


__all__ = [
    "DEFAULT_GF256_POLY",
    "FalsifyVerdict",
    "Verdict",
    "falsify_blob",
    "falsify_constant",
    "falsify_input_dependency",
    "gf256_inv",
    "gf256_mul",
    "gf256_tables",
    "solve_gf256_linear_system",
]
