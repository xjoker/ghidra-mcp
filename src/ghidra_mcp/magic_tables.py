"""Build-independent first-difference magic-offset pointer table solver.

Recovers obfuscated pointer tables in ``.data.rel.ro`` / ``__DATA_CONST`` / ``__const``
where each slot stores ``slot_value = (target_va - magic) mod 2^bits``.

Key idea:
  For any two slots ``w_i, w_j`` encoded with the same unknown per-build ``magic`` ``M``,
  the modular first difference ``delta = (w_j - w_i) mod 2^bits`` equals ``(t_j - t_i)``,
  completely eliminating ``M``. Combining first-difference elimination with anchor
  intersection voting (``M = (anchor - w_i) mod 2^bits``) recovers single, adjacent,
  and interleaved multi-magic tables in milliseconds without hardcoding any build magic.
"""

from __future__ import annotations

from array import array
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
import struct
import sys
from typing import Any, Literal

from .memory_cache import MemoryMirror, _is_overlay_block, _parse_hex_address
from .seed_catalog import SeedCatalog

_PRIORITY_DATA_BLOCKS = (
    ".data.rel.ro",
    ".data.rel.ro.local",
    "__data_const",
    "__const",
    "__got",
    "__auth_const",
    "__auth_got",
    ".rodata",
    ".rdata",
    ".data",
)

_DEFAULT_MAX_BLOCK_BYTES = 64 * 1024 * 1024
_MAX_SAMPLE_SLOTS = 12
_MAX_PAIR_PROBES = 24
_DEFAULT_MAX_GAP_SLOTS = 16


@dataclass(frozen=True, slots=True)
class MagicTableEntry:
    """Single recovered pointer table slot."""

    slot: int
    raw: int
    target: int
    target_name: str | None = None
    is_anchor: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot": f"0x{self.slot:x}",
            "raw": f"0x{self.raw:x}",
            "target": f"0x{self.target:x}",
            "target_name": self.target_name,
        }


@dataclass(frozen=True, slots=True)
class MagicTableCluster:
    """Validated magic-offset pointer table cluster."""

    magic: int
    count: int
    table_start: int
    table_end: int
    anchor_hits: int
    anchor_hit_ratio: float
    entries: tuple[MagicTableEntry, ...]
    block_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "magic": f"0x{self.magic:x}",
            "count": self.count,
            "table_start": f"0x{self.table_start:x}",
            "table_end": f"0x{self.table_end:x}",
            "anchor_hit_ratio": round(self.anchor_hit_ratio, 4),
            "entries": [entry.to_dict() for entry in self.entries],
        }
        if self.block_name:
            payload["block"] = self.block_name
        return payload


def _call(obj: Any, method: str, *args: Any, default: Any = None) -> Any:
    fn = getattr(obj, method, None)
    if not callable(fn):
        return default
    try:
        return fn(*args)
    except Exception:
        return default


def _signed_mod_delta(a: int, b: int, mask: int, half: int) -> int:
    delta = (a - b) & mask
    return delta - (mask + 1) if delta >= half else delta


def _merge_ranges(ranges: Sequence[tuple[int, int]]) -> tuple[tuple[int, int], ...]:
    valid = sorted((int(s), int(e)) for s, e in ranges if int(e) > int(s))
    if not valid:
        return ()
    merged: list[tuple[int, int]] = [valid[0]]
    for start, end in valid[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            if end > prev_end:
                merged[-1] = (prev_start, end)
        else:
            merged.append((start, end))
    return tuple(merged)


def _make_range_checker(
    merged_ranges: tuple[tuple[int, int], ...],
) -> Any:
    if len(merged_ranges) == 1:
        r0, r1 = merged_ranges[0]
        return lambda addr: r0 <= addr < r1
    starts = [r[0] for r in merged_ranges]

    def _in_ranges(addr: int) -> bool:
        idx = bisect_right(starts, addr) - 1
        if idx < 0:
            return False
        s, e = merged_ranges[idx]
        return s <= addr < e

    return _in_ranges


def _unpack_words(
    data: bytes | bytearray | memoryview,
    ptr_size: int,
    byteorder: Literal["little", "big"],
) -> array[int]:
    n_slots = len(data) // ptr_size
    if n_slots <= 0:
        return array("Q" if ptr_size == 8 else "I")
    view = memoryview(data)[: n_slots * ptr_size]
    typecode = "Q" if ptr_size == 8 else "I"
    words: array[int] = array(typecode)
    words.frombytes(view)
    if (byteorder == "big") != (sys.byteorder == "big"):
        words.byteswap()
    return words


def _extract_64bit_hi32_groups(
    data: bytes | bytearray | memoryview,
    words: array[int],
    n_slots: int,
    byteorder: Literal["little", "big"],
    min_cluster_size: int,
) -> list[list[int]]:
    """Fast C-level 64-bit candidate group extraction via upper-32-bit frequency counting.

    Any cluster of >= ``min_cluster_size`` entries spanning <= 2^32 occupies at most
    two adjacent ``hi32`` buckets (``h`` and ``(h + 1) & 0xFFFFFFFF``), so by
    pigeonhole principle at least one bucket appears >= ``ceil(min_cluster_size / 2)``
    times.
    """

    u32: array[int] = array("I")
    u32.frombytes(memoryview(data)[: n_slots * 8])
    if (byteorder == "big") != (sys.byteorder == "big"):
        u32.byteswap()
    hi32 = u32[0::2] if byteorder == "big" else u32[1::2]

    counts = Counter(hi32)
    half_min = (min_cluster_size + 1) // 2
    hot = [k for k, v in counts.items() if v >= half_min]
    if not hot:
        return []

    hot_exp: set[int] = set(hot)
    for k in hot:
        hot_exp.add((k - 1) & 0xFFFFFFFF)
        hot_exp.add((k + 1) & 0xFFFFFFFF)
    hot_present = [k for k in hot_exp if k in counts]
    if not hot_present:
        return []

    cand_by_hi: dict[int, list[int]] = {}
    if len(hot_present) <= 64:
        hi_bytes = hi32.tobytes()
        pack_fmt = "<I" if sys.byteorder == "little" else ">I"
        for h in hot_present:
            needle = struct.pack(pack_fmt, h)
            idxs: list[int] = []
            pos = hi_bytes.find(needle)
            while pos != -1:
                if (pos & 3) == 0:
                    slot_idx = pos >> 2
                    w = words[slot_idx]
                    if w != 0 and w != 0xFFFFFFFFFFFFFFFF:
                        idxs.append(slot_idx)
                    pos = hi_bytes.find(needle, pos + 4)
                else:
                    pos = hi_bytes.find(needle, pos + 1)
            if idxs:
                cand_by_hi[h] = idxs
    else:
        for slot_idx, h in enumerate(hi32):
            if h in hot_exp:
                w = words[slot_idx]
                if w != 0 and w != 0xFFFFFFFFFFFFFFFF:
                    cand_by_hi.setdefault(h, []).append(slot_idx)

    if not cand_by_hi:
        return []

    # Merge adjacent hi32 buckets (including 0xFFFFFFFF <-> 0x00000000 wrap-around)
    # into connected components so clusters straddling a 2^32 boundary stay intact.
    visited: set[int] = set()
    groups: list[list[int]] = []
    for h in cand_by_hi:
        if h in visited:
            continue
        stack = [h]
        comp_idxs: list[int] = []
        while stack:
            cur = stack.pop()
            if cur in visited:
                continue
            visited.add(cur)
            comp_idxs.extend(cand_by_hi[cur])
            nxt = (cur + 1) & 0xFFFFFFFF
            prv = (cur - 1) & 0xFFFFFFFF
            if nxt in cand_by_hi and nxt not in visited:
                stack.append(nxt)
            if prv in cand_by_hi and prv not in visited:
                stack.append(prv)
        if len(comp_idxs) >= min_cluster_size:
            comp_idxs.sort()
            groups.append(comp_idxs)
    return groups


def _extract_contiguous_and_local_groups(
    words: array[int],
    n_slots: int,
    mask: int,
    half: int,
    alignment: int,
    max_span: int,
    min_cluster_size: int,
    max_gap_slots: int,
) -> list[list[int]]:
    """Extract candidate groups via contiguous run scan + local value-bucketed scan.

    Used for 32-bit pointers and for 64-bit pointers when ``max_span > 2^32``.
    """

    groups: list[list[int]] = []
    seen_spans: set[tuple[int, int]] = set()

    # 1) Contiguous run scan
    run_start = 0
    while run_start < n_slots:
        w0 = words[run_start]
        if w0 == 0 or w0 == mask:
            run_start += 1
            continue
        min_d = 0
        max_d = 0
        run_end = run_start + 1
        while run_end < n_slots:
            wj = words[run_end]
            if wj == 0 or wj == mask:
                break
            d = _signed_mod_delta(wj, w0, mask, half)
            if alignment > 1 and (d % alignment) != 0:
                break
            new_min = d if d < min_d else min_d
            new_max = d if d > max_d else max_d
            if new_max - new_min > max_span:
                break
            min_d = new_min
            max_d = new_max
            run_end += 1

        run_len = run_end - run_start
        if run_len >= min_cluster_size:
            groups.append(list(range(run_start, run_end)))
            seen_spans.add((run_start, run_end))
            run_start = run_end
        else:
            run_start += 1

    # 2) Local value-bucketed scan for interleaved / struct-embedded tables.
    # Bucket size is the smallest power of 2 >= max_span. To stay fast and
    # zero-FP on large random 32-bit buffers, only link slots within max_gap_slots.
    if max_gap_slots > 1 and n_slots >= min_cluster_size:
        bucket_shift = max(1, (max(max_span, 2) - 1).bit_length())
        num_buckets = (mask + 1) >> bucket_shift
        if num_buckets <= 0:
            num_buckets = 1
        bucket_mask = num_buckets - 1

        # Active local chains keyed by (bucket, residue) -> list of slot indices
        # Also flush chains whose last slot is > max_gap_slots behind current idx.
        active: dict[tuple[int, int], list[int]] = {}
        align_is_pow2 = alignment > 0 and (alignment & (alignment - 1)) == 0
        align_mask = alignment - 1

        def _flush_chain(chain: list[int]) -> None:
            if len(chain) >= min_cluster_size:
                span_key = (chain[0], chain[-1] + 1)
                if span_key not in seen_spans:
                    groups.append(chain)
                    seen_spans.add(span_key)

        for idx, w in enumerate(words):
            if w == 0 or w == mask:
                continue
            b = (w >> bucket_shift) & bucket_mask
            r = (w & align_mask) if align_is_pow2 else (w % alignment if alignment > 1 else 0)
            key = (b, r)
            chain = active.get(key)
            if chain is None:
                # Check adjacent buckets for boundary-straddling clusters
                for nb in ((b - 1) & bucket_mask, (b + 1) & bucket_mask):
                    cand = active.get((nb, r))
                    if cand is not None and idx - cand[-1] <= max_gap_slots:
                        if abs(_signed_mod_delta(w, words[cand[-1]], mask, half)) <= max_span:
                            chain = cand
                            key = (nb, r)
                            break
            if chain is not None:
                if idx - chain[-1] <= max_gap_slots:
                    chain.append(idx)
                else:
                    _flush_chain(chain)
                    active[key] = [idx]
            else:
                active[key] = [idx]

        for chain in active.values():
            _flush_chain(chain)

    return groups


def _split_by_alignment_and_gap(
    idxs: list[int],
    words: array[int],
    alignment: int,
    min_cluster_size: int,
    max_gap_slots: int,
) -> list[list[int]]:
    """Split a candidate index list by alignment residue and large spatial gaps."""

    if alignment > 1:
        by_res: dict[int, list[int]] = {}
        align_is_pow2 = (alignment & (alignment - 1)) == 0
        align_mask = alignment - 1
        for idx in idxs:
            w = words[idx]
            r = (w & align_mask) if align_is_pow2 else (w % alignment)
            by_res.setdefault(r, []).append(idx)
        residue_groups = [g for g in by_res.values() if len(g) >= min_cluster_size]
    else:
        residue_groups = [idxs] if len(idxs) >= min_cluster_size else []

    if max_gap_slots <= 0:
        return residue_groups

    # Allow generous gap within a residue group so interleaved multi-magic tables
    # in the same block stay together, while separating unrelated tables far apart.
    effective_gap = max(max_gap_slots, 64)
    result: list[list[int]] = []
    for grp in residue_groups:
        grp.sort()
        cur: list[int] = [grp[0]]
        for idx in grp[1:]:
            if idx - cur[-1] <= effective_gap:
                cur.append(idx)
            else:
                if len(cur) >= min_cluster_size:
                    result.append(cur)
                cur = [idx]
        if len(cur) >= min_cluster_size:
            result.append(cur)
    return result


def _vote_candidate_magics(
    group_idxs: list[int],
    words: array[int],
    sorted_anchors: list[int],
    anchor_set: set[int],
    mask: int,
    half: int,
    max_span: int,
) -> Counter[int]:
    """Recover candidate magic values via first-difference elimination + intersection voting.

    For two distinct slots ``(u_r, u_p)``, ``delta = signed_mod_delta(u_p, u_r)``.
    Any anchor ``a`` such that ``(a + delta) in anchor_set`` yields a magic vote
    ``M = (a - u_r) & mask``, mathematically equivalent to intersecting
    ``{(a - u_r) mod 2^B}`` and ``{(b - u_p) mod 2^B}`` in O(1) extra memory.
    """

    # Pick up to _MAX_SAMPLE_SLOTS distinct raw values spread across the group
    seen_vals: set[int] = set()
    distinct_vals: list[int] = []
    step = max(1, len(group_idxs) // (_MAX_SAMPLE_SLOTS * 2))
    for i in range(0, len(group_idxs), step):
        val = words[group_idxs[i]]
        if val not in seen_vals:
            seen_vals.add(val)
            distinct_vals.append(val)
            if len(distinct_vals) >= _MAX_SAMPLE_SLOTS:
                break
    if len(distinct_vals) < 2:
        for idx in group_idxs:
            val = words[idx]
            if val not in seen_vals:
                seen_vals.add(val)
                distinct_vals.append(val)
                if len(distinct_vals) >= _MAX_SAMPLE_SLOTS:
                    break

    votes: Counter[int] = Counter()
    n_vals = len(distinct_vals)
    if n_vals < 2:
        return votes

    a_min = sorted_anchors[0]
    a_max = sorted_anchors[-1]
    probes_done = 0

    for i in range(n_vals):
        u_r = distinct_vals[i]
        for j in range(i + 1, n_vals):
            u_p = distinct_vals[j]
            delta = _signed_mod_delta(u_p, u_r, mask, half)
            if delta == 0 or abs(delta) > max_span:
                continue
            probes_done += 1

            # Bound anchor search to [a_min - min(0, delta), a_max - max(0, delta)]
            lo_val = a_min - delta if delta < 0 else a_min
            hi_val = a_max - delta if delta > 0 else a_max
            if lo_val > hi_val:
                continue
            lo_idx = bisect_left(sorted_anchors, lo_val)
            hi_idx = bisect_right(sorted_anchors, hi_val)

            for k in range(lo_idx, hi_idx):
                a = sorted_anchors[k]
                if (a + delta) in anchor_set:
                    magic = (a - u_r) & mask
                    if magic != 0:
                        votes[magic] += 1

            if probes_done >= _MAX_PAIR_PROBES:
                return votes

    return votes


def _fast_first_diff_candidates(
    group_idxs: list[int],
    words: array[int],
    sorted_anchors: list[int],
    anchor_set: set[int],
    mask: int,
    half: int,
    max_span: int,
    tried_magics: set[int],
) -> list[int]:
    """Fast O(A) first-difference magic elimination using 3 distinct slots.

    Checks ``(a + d1) in anchor_set and (a + d2) in anchor_set`` in a single bounded
    pass over ``sorted_anchors``. Returns surviving non-zero candidate magics.
    """

    distinct: list[int] = []
    seen: set[int] = set()
    for idx in group_idxs:
        val = words[idx]
        if val not in seen:
            seen.add(val)
            distinct.append(val)
            if len(distinct) == 3:
                break
    if len(distinct) < 3:
        return []

    u0, u1, u2 = distinct[0], distinct[1], distinct[2]
    d1 = _signed_mod_delta(u1, u0, mask, half)
    d2 = _signed_mod_delta(u2, u0, mask, half)
    if d1 == 0 or d2 == 0 or abs(d1) > max_span or abs(d2) > max_span:
        return []

    a_min = sorted_anchors[0]
    a_max = sorted_anchors[-1]
    lo_val = max(a_min, a_min - d1, a_min - d2)
    hi_val = min(a_max, a_max - d1, a_max - d2)
    if lo_val > hi_val:
        return []

    lo_idx = bisect_left(sorted_anchors, lo_val)
    hi_idx = bisect_right(sorted_anchors, hi_val)

    candidates: list[int] = []
    for k in range(lo_idx, hi_idx):
        a = sorted_anchors[k]
        if (a + d1) in anchor_set and (a + d2) in anchor_set:
            magic = (a - u0) & mask
            if magic != 0 and magic not in tried_magics:
                candidates.append(magic)
    return candidates


def _build_validated_cluster(
    magic: int,
    remaining: list[int],
    words: array[int],
    base_va: int,
    ptr_size: int,
    anchor_set: set[int],
    anchor_names: Mapping[int, str] | None,
    in_exec_ranges: Any,
    mask: int,
    min_cluster_size: int,
    min_distinct: int,
    min_anchor_ratio: float,
    other_claimed: set[int] | None = None,
) -> tuple[MagicTableCluster, set[int]] | None:
    """Validate a candidate magic on ``remaining`` and build a cluster if valid."""

    matched_idxs: list[int] = []
    anchor_hits = 0
    distinct_anchor_targets: set[int] = set()

    for idx in remaining:
        t = (words[idx] + magic) & mask
        if not in_exec_ranges(t):
            continue
        is_anchor = t in anchor_set
        if not is_anchor and other_claimed and idx in other_claimed:
            continue
        matched_idxs.append(idx)
        if is_anchor:
            anchor_hits += 1
            distinct_anchor_targets.add(t)

    if len(matched_idxs) < min_cluster_size:
        return None
    if len(distinct_anchor_targets) < min_distinct:
        return None

    ratio = anchor_hits / len(matched_idxs)
    if ratio < min_anchor_ratio:
        return None

    # Include any zero-valued slot inside [min_idx, max_idx] that legitimately decodes
    # to (0 + magic) == magic in anchor_set & exec_ranges.
    matched_set = set(matched_idxs)
    if magic in anchor_set and in_exec_ranges(magic):
        lo_i, hi_i = matched_idxs[0], matched_idxs[-1]
        for idx in range(lo_i, hi_i + 1):
            if idx not in matched_set and words[idx] == 0:
                matched_idxs.append(idx)
                matched_set.add(idx)
                anchor_hits += 1
                distinct_anchor_targets.add(magic)
        matched_idxs.sort()
        ratio = anchor_hits / len(matched_idxs)

    entries = tuple(
        MagicTableEntry(
            slot=base_va + idx * ptr_size,
            raw=int(words[idx]),
            target=(int(words[idx]) + magic) & mask,
            target_name=(
                str(anchor_names[(int(words[idx]) + magic) & mask])
                if anchor_names and ((int(words[idx]) + magic) & mask) in anchor_names
                else None
            ),
            is_anchor=((int(words[idx]) + magic) & mask) in anchor_set,
        )
        for idx in matched_idxs
    )
    cluster = MagicTableCluster(
        magic=magic,
        count=len(entries),
        table_start=entries[0].slot,
        table_end=entries[-1].slot + ptr_size,
        anchor_hits=anchor_hits,
        anchor_hit_ratio=ratio,
        entries=entries,
    )
    return cluster, matched_set


def _solve_group(
    group_idxs: list[int],
    words: array[int],
    base_va: int,
    ptr_size: int,
    sorted_anchors: list[int],
    anchor_set: set[int],
    anchor_names: Mapping[int, str] | None,
    in_exec_ranges: Any,
    mask: int,
    half: int,
    max_span: int,
    min_cluster_size: int,
    min_anchor_ratio: float,
) -> list[MagicTableCluster]:
    """Solve one candidate slot group, supporting multiple magics within the same group."""

    min_distinct = min(3, min_cluster_size)
    remaining = list(group_idxs)
    clusters: list[MagicTableCluster] = []
    tried_magics: set[int] = set()

    while len(remaining) >= min_cluster_size:
        # Quick distinctness check to skip constant / zero runs immediately
        distinct_raw = {words[i] for i in remaining}
        if len(distinct_raw) < min_distinct:
            break

        # Stage 1: Fast 3-slot first-difference elimination (handles 99% of contiguous
        # / single-magic groups in a single O(A) pass).
        fast_cands = _fast_first_diff_candidates(
            remaining, words, sorted_anchors, anchor_set, mask, half, max_span, tried_magics
        )
        fast_best: tuple[MagicTableCluster, set[int]] | None = None
        fast_score: tuple[int, float, int] = (-1, -1.0, 0)
        for m in fast_cands:
            built = _build_validated_cluster(
                m,
                remaining,
                words,
                base_va,
                ptr_size,
                anchor_set,
                anchor_names,
                in_exec_ranges,
                mask,
                min_cluster_size,
                min_distinct,
                min_anchor_ratio,
            )
            if built is not None:
                c, mset = built
                sc = (c.anchor_hits, c.anchor_hit_ratio, -c.table_start)
                if sc > fast_score:
                    fast_best = (c, mset)
                    fast_score = sc

        if fast_best is not None:
            cluster, matched_set = fast_best
            clusters.append(cluster)
            tried_magics.add(cluster.magic)
            remaining = [idx for idx in remaining if idx not in matched_set]
            continue

        # Stage 2: Multi-pair intersection voting for interleaved / partial-anchor groups.
        votes = _vote_candidate_magics(
            remaining, words, sorted_anchors, anchor_set, mask, half, max_span
        )
        if not votes:
            break

        top_candidates = [
            (m, v) for m, v in votes.most_common(16) if m != 0 and m not in tried_magics
        ]
        if not top_candidates:
            break

        # Precompute anchor-hit sets for strong candidates so interleaved magics with
        # small |M1 - M2| do not penalize each other's anchor_hit_ratio.
        strong_anchor_slots: dict[int, set[int]] = {}
        for m, _ in top_candidates:
            a_slots: set[int] = set()
            a_targets: set[int] = set()
            for idx in remaining:
                t = (words[idx] + m) & mask
                if t in anchor_set and in_exec_ranges(t):
                    a_slots.add(idx)
                    a_targets.add(t)
            if len(a_targets) >= min_distinct and len(a_slots) >= max(
                1, int(min_cluster_size * min_anchor_ratio)
            ):
                strong_anchor_slots[m] = a_slots

        best_cluster: MagicTableCluster | None = None
        best_score: tuple[int, float, int] = (-1, -1.0, 0)
        best_matched_set: set[int] = set()

        for m, _ in top_candidates:
            if m not in strong_anchor_slots:
                tried_magics.add(m)
                continue

            other_claimed: set[int] = set()
            for om, o_slots in strong_anchor_slots.items():
                if om != m:
                    other_claimed.update(o_slots)

            built = _build_validated_cluster(
                m,
                remaining,
                words,
                base_va,
                ptr_size,
                anchor_set,
                anchor_names,
                in_exec_ranges,
                mask,
                min_cluster_size,
                min_distinct,
                min_anchor_ratio,
                other_claimed=other_claimed,
            )
            if built is None:
                tried_magics.add(m)
                continue

            c, mset = built
            score = (c.anchor_hits, c.anchor_hit_ratio, -c.table_start)
            if score > best_score:
                best_cluster = c
                best_score = score
                best_matched_set = mset

        if best_cluster is None:
            break

        clusters.append(best_cluster)
        tried_magics.add(best_cluster.magic)
        remaining = [idx for idx in remaining if idx not in best_matched_set]

    return clusters


def solve_magic_offset_tables(
    data: bytes | bytearray | memoryview,
    base_va: int,
    anchors: Iterable[int] | Mapping[int, str],
    *,
    exec_ranges: Sequence[tuple[int, int]] | None = None,
    ptr_size: int = 8,
    byteorder: Literal["little", "big"] = "little",
    alignment: int = 4,
    min_cluster_size: int = 5,
    min_anchor_ratio: float = 0.7,
    max_span: int | None = None,
    max_gap_slots: int = _DEFAULT_MAX_GAP_SLOTS,
    anchor_names: Mapping[int, str] | None = None,
) -> list[MagicTableCluster]:
    """Solve magic-offset pointer tables (``slot = (target - magic) mod 2^bits``).

    Args:
        data: Raw data-segment bytes.
        base_va: Virtual address of ``data[0]``.
        anchors: Known valid target addresses (iterable of ints or ``{va: name}`` mapping).
        exec_ranges: Valid executable VA ranges ``[(start, end), ...]`` (half-open).
            Defaults to ``[(min(anchors), max(anchors) + alignment)]`` when ``None``.
        ptr_size: Pointer width in bytes (``4`` or ``8``).
        byteorder: Endianness (``"little"`` or ``"big"``).
        alignment: Required target alignment in bytes (default ``4`` for ARM64, ``2`` for Thumb/x86).
        min_cluster_size: Minimum number of entries per recovered cluster (default ``5``).
        min_anchor_ratio: Minimum fraction of cluster entries hitting ``anchors`` (default ``0.7``).
        max_span: Maximum target VA span within a cluster; inferred from ``exec_ranges`` if ``None``.
        max_gap_slots: Maximum slot gap for interleaved/non-contiguous table linking.
        anchor_names: Optional ``{va: name}`` mapping for target name resolution.

    Returns:
        List of validated :class:`MagicTableCluster` objects sorted by ``(table_start, magic)``.
    """

    if ptr_size not in (4, 8):
        raise ValueError(f"ptr_size must be 4 or 8, got {ptr_size!r}")
    if byteorder not in ("little", "big"):
        raise ValueError(f"byteorder must be 'little' or 'big', got {byteorder!r}")
    if alignment < 1:
        raise ValueError(f"alignment must be >= 1, got {alignment!r}")
    if min_cluster_size < 2:
        raise ValueError(f"min_cluster_size must be >= 2, got {min_cluster_size!r}")
    if not (0.0 < min_anchor_ratio <= 1.0):
        raise ValueError(f"min_anchor_ratio must be in (0, 1], got {min_anchor_ratio!r}")

    n_slots = len(data) // ptr_size
    if n_slots < min_cluster_size:
        return []

    bits = ptr_size * 8
    mask = (1 << bits) - 1
    half = 1 << (bits - 1)

    names_map: Mapping[int, str] | None = None
    if isinstance(anchors, Mapping):
        anchor_set = {addr & mask for addr in anchors}
        if anchor_names:
            merged_names = {addr & mask: str(name) for addr, name in anchors.items() if name}
            for addr, name in anchor_names.items():
                if name:
                    merged_names[int(addr) & mask] = str(name)
            names_map = merged_names
        else:
            names_map = anchors
    else:
        anchor_set = {int(addr) & mask for addr in anchors}
        if anchor_names:
            names_map = {int(addr) & mask: str(name) for addr, name in anchor_names.items() if name}

    min_distinct = min(3, min_cluster_size)
    if len(anchor_set) < min_distinct:
        return []

    sorted_anchors = sorted(anchor_set)

    if exec_ranges is None:
        merged_ranges = ((sorted_anchors[0], sorted_anchors[-1] + max(alignment, 1)),)
    else:
        merged_ranges = _merge_ranges(exec_ranges)
        if not merged_ranges:
            return []

    in_exec_ranges = _make_range_checker(merged_ranges)

    if max_span is None:
        span = merged_ranges[-1][1] - merged_ranges[0][0]
        max_span = max(span, 4096)
    max_span = min(max_span, half - 1)

    words = _unpack_words(data, ptr_size, byteorder)

    if ptr_size == 8 and max_span <= (1 << 32):
        raw_groups = _extract_64bit_hi32_groups(
            data, words, n_slots, byteorder, min_cluster_size
        )
    else:
        raw_groups = _extract_contiguous_and_local_groups(
            words,
            n_slots,
            mask,
            half,
            alignment,
            max_span,
            min_cluster_size,
            max_gap_slots,
        )

    if not raw_groups:
        return []

    # Solve each refined candidate group and deduplicate clusters
    all_clusters: list[MagicTableCluster] = []
    seen_cluster_keys: set[tuple[int, int, int]] = set()

    for raw_grp in raw_groups:
        refined = _split_by_alignment_and_gap(
            raw_grp, words, alignment, min_cluster_size, max_gap_slots
        )
        for sub_grp in refined:
            solved = _solve_group(
                sub_grp,
                words,
                base_va,
                ptr_size,
                sorted_anchors,
                anchor_set,
                names_map,
                in_exec_ranges,
                mask,
                half,
                max_span,
                min_cluster_size,
                min_anchor_ratio,
            )
            for cluster in solved:
                ckey = (cluster.magic, cluster.table_start, cluster.table_end)
                if ckey not in seen_cluster_keys:
                    seen_cluster_keys.add(ckey)
                    all_clusters.append(cluster)

    all_clusters.sort(key=lambda c: (c.table_start, c.magic))
    return all_clusters


# ---------------------------------------------------------------------------
# Program / MemoryMirror / SeedCatalog adapter
# ---------------------------------------------------------------------------


def _detect_pointer_size(program: Any | None, seed_catalog: SeedCatalog | None) -> int:
    if program is not None:
        for size in (
            _call(program, "getDefaultPointerSize"),
            _call(
                _call(_call(program, "getAddressFactory"), "getDefaultAddressSpace"),
                "getPointerSize",
            ),
        ):
            if size in (4, 8):
                return int(size)
    if seed_catalog is not None:
        arch = seed_catalog.arch.lower()
        if arch in {"x86", "arm"}:
            return 4
        if arch in {"aarch64", "x86_64"}:
            return 8
    return 8


def _detect_byteorder(program: Any | None) -> Literal["little", "big"]:
    if program is not None:
        memory = _call(program, "getMemory")
        for candidate in (memory, _call(program, "getLanguage")):
            res = _call(candidate, "isBigEndian")
            if res is not None:
                return "big" if bool(res) else "little"
    return "little"


def _detect_default_alignment(
    program: Any | None,
    seed_catalog: SeedCatalog | None,
    ptr_size: int,
) -> int:
    arch_hint = ""
    if seed_catalog is not None and seed_catalog.arch:
        arch_hint = seed_catalog.arch.lower()
    elif program is not None:
        language = _call(program, "getLanguage")
        proc = _call(language, "getProcessor")
        if proc is not None:
            arch_hint = str(proc).strip().lower()
        else:
            lang_id = _call(program, "getLanguageID") or _call(language, "getLanguageID")
            if lang_id is not None:
                arch_hint = str(lang_id).strip().lower()

    if any(tok in arch_hint for tok in ("aarch64", "arm64")):
        return 4
    if any(tok in arch_hint for tok in ("x86", "i386", "amd64", "thumb")):
        return 2
    if arch_hint == "arm" or arch_hint.startswith("arm:"):
        return 2 if ptr_size == 4 else 4
    return 4


def _is_synthetic_func_name(name: str) -> bool:
    return not name or name.startswith("FUN_")


def _gather_anchors(
    program: Any | None,
    seed_catalog: SeedCatalog | None,
) -> dict[int, str]:
    anchors: dict[int, str] = {}

    if seed_catalog is not None:
        for fn in seed_catalog.functions:
            anchors[int(fn.entry)] = str(fn.name or f"FUN_{int(fn.entry):x}")

    if program is not None:
        fn_mgr = _call(program, "getFunctionManager")
        if fn_mgr is not None:
            fn_iter = _call(fn_mgr, "getFunctions", True)
            if fn_iter is None:
                fn_iter = _call(fn_mgr, "getFunctionsNoStubs", True)
            if fn_iter is not None:
                for fn in fn_iter:
                    entry_addr = _call(fn, "getEntryPoint")
                    if entry_addr is None:
                        continue
                    offset = _call(entry_addr, "getOffset")
                    if offset is None:
                        continue
                    va = int(offset)
                    name = str(_call(fn, "getName", default="") or "")
                    existing = anchors.get(va)
                    if existing is None or (
                        _is_synthetic_func_name(existing) and not _is_synthetic_func_name(name)
                    ):
                        anchors[va] = name or f"FUN_{va:x}"

    return anchors


def _block_priority(name: str) -> tuple[int, str]:
    low = name.strip().lower()
    for idx, marker in enumerate(_PRIORITY_DATA_BLOCKS):
        if low == marker or low.endswith(marker) or marker in low:
            return (idx, low)
    return (len(_PRIORITY_DATA_BLOCKS), low)


def _read_ghidra_block_bytes(memory: Any, block: Any, start_addr: Any, size: int) -> bytes | None:
    if size <= 0:
        return b""
    # Try block.getBytes(start, buf) or memory.getBytes(start, buf)
    for owner in (block, memory):
        get_bytes = getattr(owner, "getBytes", None)
        if not callable(get_bytes):
            continue
        buf = bytearray(size)
        try:
            res = get_bytes(start_addr, buf)
            if isinstance(res, (bytes, bytearray)):
                return bytes(res[:size])
            if res is None or int(res) == size:
                return bytes(buf)
        except Exception:
            pass
    # Fallback: block.getData() stream
    data_stream = _call(block, "getData")
    if data_stream is not None:
        read_fn = getattr(data_stream, "read", None)
        if callable(read_fn):
            try:
                raw = read_fn(size)
                if isinstance(raw, (bytes, bytearray)):
                    return bytes(raw)
            except Exception:
                pass
    return None


def _is_non_ram_block(block: Any) -> bool:
    if bool(_call(block, "isOverlay", default=False)):
        return True
    if bool(_call(block, "isExternalBlock", default=False)):
        return True
    name = str(_call(block, "getName", default="") or "").strip().upper()
    if name in {"EXTERNAL", "STACK", "OTHER", "HASH"}:
        return True
    start = _call(block, "getStart")
    space = _call(start, "getAddressSpace") if start is not None else None
    if space is not None:
        if bool(_call(space, "isOverlaySpace", default=False)):
            return True
        if bool(_call(space, "isExternalSpace", default=False)):
            return True
        if bool(_call(space, "isStackSpace", default=False)):
            return True
    return False


def scan_program_magic_tables(
    program: Any | None = None,
    *,
    mirror: MemoryMirror | None = None,
    seed_catalog: SeedCatalog | None = None,
    min_cluster_size: int = 5,
    min_anchor_ratio: float = 0.7,
    alignment: int | None = None,
    max_span: int | None = None,
    max_gap_slots: int = _DEFAULT_MAX_GAP_SLOTS,
    block_names: Sequence[str] | None = None,
    max_block_bytes: int = _DEFAULT_MAX_BLOCK_BYTES,
) -> dict[str, Any]:
    """Scan a program's constant/data blocks for magic-offset pointer tables.

    Reads ``.data.rel.ro`` / ``__DATA_CONST`` / ``__const`` / readable non-exec data blocks
    from ``mirror`` (zero-JVM mmap when available) or ``program.getMemory()``, gathers
    function anchors from ``seed_catalog`` and ``program.getFunctionManager()``, and runs
    :func:`solve_magic_offset_tables`.

    Returns:
        JSON-ready dict with ``clusters``, ``scanned_blocks``, and ``total_clusters``.
    """

    ptr_size = _detect_pointer_size(program, seed_catalog)
    byteorder = _detect_byteorder(program)
    eff_alignment = (
        alignment
        if alignment is not None
        else _detect_default_alignment(program, seed_catalog, ptr_size)
    )

    anchors = _gather_anchors(program, seed_catalog)
    if len(anchors) < min(3, min_cluster_size):
        return {
            "clusters": [],
            "scanned_blocks": [],
            "total_clusters": 0,
        }

    block_filter = (
        {name.strip().lower() for name in block_names if name.strip()}
        if block_names is not None
        else None
    )

    exec_ranges: list[tuple[int, int]] = []
    # (priority_key, block_name, base_va, raw_bytes)
    candidate_blocks: list[tuple[tuple[int, str], str, int, bytes]] = []

    memory = _call(program, "getMemory") if program is not None else None
    if memory is not None:
        raw_blocks = list(_call(memory, "getBlocks", default=()) or ())
        for blk in raw_blocks:
            if _is_non_ram_block(blk):
                continue
            if not bool(_call(blk, "isInitialized", default=False)):
                continue
            start_addr = _call(blk, "getStart")
            size = int(_call(blk, "getSize", default=0) or 0)
            if start_addr is None or size <= 0:
                continue
            start_va = _call(start_addr, "getOffset")
            if start_va is None:
                parsed = _parse_hex_address(str(start_addr))
                if parsed is None:
                    continue
                start_va = parsed
            start_va = int(start_va)

            is_exec = bool(_call(blk, "isExecute", default=False))
            if is_exec:
                exec_ranges.append((start_va, start_va + size))
                continue

            is_read = bool(_call(blk, "isRead", default=True))
            if not is_read or size < min_cluster_size * ptr_size or size > max_block_bytes:
                continue

            blk_name = str(_call(blk, "getName", default="") or f"block_0x{start_va:x}")
            if block_filter is not None and blk_name.strip().lower() not in block_filter:
                continue

            raw_data: bytes | None = None
            if mirror is not None:
                mirrored = mirror.read_bytes(str(start_addr), size)
                if mirrored is not None and len(mirrored[1]) == size:
                    raw_data = mirrored[1]
            if raw_data is None:
                raw_data = _read_ghidra_block_bytes(memory, blk, start_addr, size)
            if raw_data:
                candidate_blocks.append((_block_priority(blk_name), blk_name, start_va, raw_data))

    elif mirror is not None:
        # Pure zero-JVM fallback using MemoryMirror + SeedCatalog
        with mirror.lease() as mm:
            if mm is not None:
                for idx, blk_meta in enumerate(mirror.blocks):
                    if _is_overlay_block(blk_meta):
                        continue
                    if blk_meta.size < min_cluster_size * ptr_size or blk_meta.size > max_block_bytes:
                        continue
                    start_va = _parse_hex_address(blk_meta.start_text)
                    if start_va is None:
                        continue
                    blk_name = f"mirror_{idx}_0x{start_va:x}"
                    if block_filter is not None and blk_name.lower() not in block_filter:
                        continue
                    raw_data = mm[blk_meta.file_offset : blk_meta.file_offset + blk_meta.size]
                    candidate_blocks.append(
                        (_block_priority(blk_name), blk_name, start_va, bytes(raw_data))
                    )

    candidate_blocks.sort(key=lambda item: (item[0], item[2]))

    eff_exec_ranges: Sequence[tuple[int, int]] | None = exec_ranges if exec_ranges else None
    scanned_blocks: list[str] = []
    clusters_out: list[dict[str, Any]] = []

    for _, blk_name, base_va, raw_data in candidate_blocks:
        scanned_blocks.append(blk_name)
        found = solve_magic_offset_tables(
            raw_data,
            base_va,
            anchors,
            exec_ranges=eff_exec_ranges,
            ptr_size=ptr_size,
            byteorder=byteorder,
            alignment=eff_alignment,
            min_cluster_size=min_cluster_size,
            min_anchor_ratio=min_anchor_ratio,
            max_span=max_span,
            max_gap_slots=max_gap_slots,
        )
        for cluster in found:
            tagged = MagicTableCluster(
                magic=cluster.magic,
                count=cluster.count,
                table_start=cluster.table_start,
                table_end=cluster.table_end,
                anchor_hits=cluster.anchor_hits,
                anchor_hit_ratio=cluster.anchor_hit_ratio,
                entries=cluster.entries,
                block_name=blk_name,
            )
            clusters_out.append(tagged.to_dict())

    return {
        "clusters": clusters_out,
        "scanned_blocks": scanned_blocks,
        "total_clusters": len(clusters_out),
    }
