"""Build-independent first-difference magic-offset pointer table solver."""

from __future__ import annotations

from array import array
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
import struct
import sys
from typing import Any, Literal

from .memory_cache import MemoryMirror, _is_overlay_block, _parse_hex_address
from .seed_catalog import SeedCatalog

_PRIORITY_DATA_BLOCKS = (
    ".data.rel.ro", ".data.rel.ro.local", "__data_const", "__const",
    "__got", "__auth_const", "__auth_got", ".rodata", ".rdata", ".data",
)
_DEFAULT_MAX_BLOCK_BYTES = 64 * 1024 * 1024
_MAX_SAMPLE_SLOTS, _MAX_PAIR_PROBES, _DEFAULT_MAX_GAP_SLOTS = 12, 24, 16


@dataclass(frozen=True, slots=True)
class MagicTableEntry:
    slot: int
    raw: int
    target: int
    target_name: str | None = None
    is_anchor: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot": f"0x{self.slot:x}", "raw": f"0x{self.raw:x}",
            "target": f"0x{self.target:x}", "target_name": self.target_name,
        }


@dataclass(frozen=True, slots=True)
class MagicTableCluster:
    magic: int
    count: int
    table_start: int
    table_end: int
    anchor_hits: int
    anchor_hit_ratio: float
    entries: tuple[MagicTableEntry, ...]
    block_name: str = ""

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "magic": f"0x{self.magic:x}", "count": self.count,
            "table_start": f"0x{self.table_start:x}", "table_end": f"0x{self.table_end:x}",
            "anchor_hit_ratio": round(self.anchor_hit_ratio, 4),
            "entries": [e.to_dict() for e in self.entries],
        }
        if self.block_name:
            out["block"] = self.block_name
        return out


def _call(obj: Any, method: str, *args: Any, default: Any = None) -> Any:
    fn = getattr(obj, method, None)
    if not callable(fn):
        return default
    try:
        return fn(*args)
    except Exception:
        return default


def _signed_mod_delta(a: int, b: int, mask: int, half: int) -> int:
    d = (a - b) & mask
    return d - (mask + 1) if d >= half else d


def _unpack_array(
    data: bytes | bytearray | memoryview, n_bytes: int, tc: str, byteorder: Literal["little", "big"]
) -> array[int]:
    arr: array[int] = array(tc)
    if n_bytes > 0:
        arr.frombytes(memoryview(data)[:n_bytes])
        if (byteorder == "big") != (sys.byteorder == "big"):
            arr.byteswap()
    return arr


def _extract_64bit_hi32_groups(
    data: bytes | bytearray | memoryview, words: array[int], n_slots: int,
    byteorder: Literal["little", "big"], min_cluster_size: int,
) -> list[list[int]]:
    u32 = _unpack_array(data, n_slots * 8, "I", byteorder)
    hi32 = u32[0::2] if byteorder == "big" else u32[1::2]
    counts = Counter(hi32)
    half_min = (min_cluster_size + 1) // 2
    hot_exp = {
        x for k, v in counts.items() if v >= half_min
        for x in (k, (k - 1) & 0xFFFFFFFF, (k + 1) & 0xFFFFFFFF)
    }
    hot_present = [k for k in hot_exp if k in counts]
    if not hot_present:
        return []
    cand_by_hi: dict[int, list[int]] = {}
    if len(hot_present) <= 64:
        hi_bytes, fmt = hi32.tobytes(), "<I" if sys.byteorder == "little" else ">I"
        for h in hot_present:
            needle, idxs, pos = struct.pack(fmt, h), [], 0
            while (pos := hi_bytes.find(needle, pos)) != -1:
                if (pos & 3) == 0 and words[si := pos >> 2] not in (0, 0xFFFFFFFFFFFFFFFF):
                    idxs.append(si)
                pos += 4 if (pos & 3) == 0 else 1
            if idxs:
                cand_by_hi[h] = idxs
    else:
        for si, h in enumerate(hi32):
            if h in hot_exp and words[si] not in (0, 0xFFFFFFFFFFFFFFFF):
                cand_by_hi.setdefault(h, []).append(si)
    visited: set[int] = set()
    groups: list[list[int]] = []
    for h in cand_by_hi:
        if h in visited:
            continue
        stack, comp = [h], []
        while stack:
            if (cur := stack.pop()) in visited:
                continue
            visited.add(cur)
            comp.extend(cand_by_hi[cur])
            stack.extend(
                nb for nb in ((cur + 1) & 0xFFFFFFFF, (cur - 1) & 0xFFFFFFFF)
                if nb in cand_by_hi and nb not in visited
            )
        if len(comp) >= min_cluster_size:
            groups.append(sorted(comp))
    return groups


def _extract_contiguous_and_local_groups(
    words: array[int], n_slots: int, mask: int, half: int,
    alignment: int, max_span: int, min_cluster_size: int, max_gap_slots: int,
) -> list[list[int]]:
    groups: list[list[int]] = []
    seen_spans: set[tuple[int, int]] = set()
    rs = 0
    while rs < n_slots:
        if (w0 := words[rs]) in (0, mask):
            rs += 1
            continue
        min_d, max_d, re_ = 0, 0, rs + 1
        while re_ < n_slots and (wj := words[re_]) not in (0, mask):
            d = _signed_mod_delta(wj, w0, mask, half)
            if (alignment > 1 and d % alignment) or (
                (nmax := max(max_d, d)) - (nmin := min(min_d, d)) > max_span
            ):
                break
            min_d, max_d, re_ = nmin, nmax, re_ + 1
        if re_ - rs >= min_cluster_size:
            groups.append(list(range(rs, re_)))
            seen_spans.add((rs, re_))
            rs = re_
        else:
            rs += 1
    if max_gap_slots <= 1 or n_slots < min_cluster_size:
        return groups
    bshift = max(1, (max(max_span, 2) - 1).bit_length())
    bmask = max(1, (mask + 1) >> bshift) - 1
    active: dict[tuple[int, int], list[int]] = {}
    pow2, amask = alignment > 0 and (alignment & (alignment - 1)) == 0, alignment - 1

    def _flush(ch: list[int]) -> None:
        if len(ch) >= min_cluster_size and (sk := (ch[0], ch[-1] + 1)) not in seen_spans:
            groups.append(ch)
            seen_spans.add(sk)

    for idx, w in enumerate(words):
        if w in (0, mask):
            continue
        b = (w >> bshift) & bmask
        r = (w & amask) if pow2 else (w % alignment if alignment > 1 else 0)
        key, chain = (b, r), active.get((b, r))
        if chain is None:
            for nb in ((b - 1) & bmask, (b + 1) & bmask):
                if (
                    (cand := active.get((nb, r))) is not None
                    and idx - cand[-1] <= max_gap_slots
                    and abs(_signed_mod_delta(w, words[cand[-1]], mask, half)) <= max_span
                ):
                    chain, key = cand, (nb, r)
                    break
        if chain is not None and idx - chain[-1] <= max_gap_slots:
            chain.append(idx)
        else:
            if chain is not None:
                _flush(chain)
            active[key] = [idx]
    for ch in active.values():
        _flush(ch)
    return groups


def _split_by_alignment_and_gap(
    idxs: list[int], words: array[int], alignment: int, min_cluster_size: int, max_gap_slots: int
) -> list[list[int]]:
    if alignment > 1:
        by_res: dict[int, list[int]] = {}
        pow2, amask = (alignment & (alignment - 1)) == 0, alignment - 1
        for idx in idxs:
            w = words[idx]
            by_res.setdefault((w & amask) if pow2 else (w % alignment), []).append(idx)
        res_grps = [g for g in by_res.values() if len(g) >= min_cluster_size]
    else:
        res_grps = [idxs] if len(idxs) >= min_cluster_size else []
    if max_gap_slots <= 0:
        return res_grps
    eff_gap, out = max(max_gap_slots, 64), []
    for grp in res_grps:
        grp.sort()
        cuts = [0, *(i for i in range(1, len(grp)) if grp[i] - grp[i - 1] > eff_gap), len(grp)]
        out.extend(grp[a:b] for a, b in zip(cuts, cuts[1:], strict=False) if b - a >= min_cluster_size)
    return out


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
    """Solve magic-offset pointer tables (``slot = (target - magic) mod 2^bits``)."""
    for bad, msg in (
        (ptr_size not in (4, 8), f"ptr_size must be 4 or 8, got {ptr_size!r}"),
        (byteorder not in ("little", "big"), f"byteorder must be 'little' or 'big', got {byteorder!r}"),
        (alignment < 1, f"alignment must be >= 1, got {alignment!r}"),
        (min_cluster_size < 2, f"min_cluster_size must be >= 2, got {min_cluster_size!r}"),
        (not (0.0 < min_anchor_ratio <= 1.0), f"min_anchor_ratio must be in (0, 1], got {min_anchor_ratio!r}"),
    ):
        if bad:
            raise ValueError(msg)

    n_slots = len(data) // ptr_size
    if n_slots < min_cluster_size:
        return []
    bits = ptr_size * 8
    mask, half = (1 << bits) - 1, 1 << (bits - 1)
    anchor_set = {int(a) & mask for a in anchors}
    names_map: Mapping[int, str] | None = (
        anchors if isinstance(anchors, Mapping) and not anchor_names else (
            {
                **({a & mask: str(n) for a, n in anchors.items() if n} if isinstance(anchors, Mapping) else {}),
                **{int(a) & mask: str(n) for a, n in anchor_names.items() if n},
            } if anchor_names else None
        )
    )
    min_distinct = min(3, min_cluster_size)
    if len(anchor_set) < min_distinct:
        return []
    sorted_anchors = sorted(anchor_set)
    a_min, a_max = sorted_anchors[0], sorted_anchors[-1]
    merged: list[tuple[int, int]] = []
    for s, e in (
        [(a_min, a_max + max(alignment, 1))]
        if exec_ranges is None
        else sorted((int(s), int(e)) for s, e in exec_ranges if int(e) > int(s))
    ):
        if merged and s <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], e))
        else:
            merged.append((s, e))
    if not merged:
        return []
    r_starts = [r[0] for r in merged]

    def in_exec(addr: int) -> bool:
        i = bisect_right(r_starts, addr) - 1
        return i >= 0 and merged[i][0] <= addr < merged[i][1]

    eff_span = min(max(merged[-1][1] - merged[0][0], 4096) if max_span is None else max_span, half - 1)
    words = _unpack_array(data, n_slots * ptr_size, "Q" if ptr_size == 8 else "I", byteorder)
    raw_groups = (
        _extract_64bit_hi32_groups(data, words, n_slots, byteorder, min_cluster_size)
        if ptr_size == 8 and eff_span <= (1 << 32)
        else _extract_contiguous_and_local_groups(
            words, n_slots, mask, half, alignment, eff_span, min_cluster_size, max_gap_slots
        )
    )
    if not raw_groups:
        return []

    def _build_cluster(
        magic: int, rem: list[int], claimed: set[int] | None = None
    ) -> tuple[MagicTableCluster, set[int]] | None:
        m_idxs = [
            i for i in rem
            if in_exec(t := (words[i] + magic) & mask)
            and (t in anchor_set or not (claimed and i in claimed))
        ]
        if len(m_idxs) < min_cluster_size:
            return None
        a_targets = [t for i in m_idxs if (t := (words[i] + magic) & mask) in anchor_set]
        hits = len(a_targets)
        if len(set(a_targets)) < min_distinct or (hits / len(m_idxs)) < min_anchor_ratio:
            return None
        m_set = set(m_idxs)
        if magic in anchor_set and in_exec(magic) and (
            zeros := [i for i in range(m_idxs[0], m_idxs[-1] + 1) if i not in m_set and words[i] == 0]
        ):
            m_idxs = sorted(m_idxs + zeros)
            m_set.update(zeros)
            hits += len(zeros)
        entries = tuple(
            MagicTableEntry(
                base_va + i * ptr_size, raw := int(words[i]), t := (raw + magic) & mask,
                str(names_map[t]) if names_map and t in names_map else None, t in anchor_set,
            )
            for i in m_idxs
        )
        return (
            MagicTableCluster(
                magic, len(entries), entries[0].slot, entries[-1].slot + ptr_size,
                hits, hits / len(entries), entries,
            ),
            m_set,
        )

    def _pick_best(
        magics: Iterable[int], rem: list[int],
        other: Mapping[int, set[int]] | None = None, tried: set[int] | None = None,
    ) -> tuple[MagicTableCluster, set[int]] | None:
        best, best_sc = None, (-1, -1.0, 0)
        for m in magics:
            if (built := _build_cluster(m, rem, other.get(m) if other else None)) is None:
                if tried is not None:
                    tried.add(m)
            elif (sc := (built[0].anchor_hits, built[0].anchor_hit_ratio, -built[0].table_start)) > best_sc:
                best, best_sc = built, sc
        return best

    def _fast_cands(rem: list[int], tried: set[int]) -> list[int]:
        dist = list(dict.fromkeys(words[i] for i in rem[:64]))[:3]
        if len(dist) < 3 and len(dist := list(dict.fromkeys(words[i] for i in rem))[:3]) < 3:
            return []
        u0, u1, u2 = dist
        d1, d2 = _signed_mod_delta(u1, u0, mask, half), _signed_mod_delta(u2, u0, mask, half)
        lo_v, hi_v = max(a_min, a_min - d1, a_min - d2), min(a_max, a_max - d1, a_max - d2)
        if not d1 or not d2 or abs(d1) > eff_span or abs(d2) > eff_span or lo_v > hi_v:
            return []
        return [
            m for k in range(bisect_left(sorted_anchors, lo_v), bisect_right(sorted_anchors, hi_v))
            if ((a := sorted_anchors[k]) + d1) in anchor_set and (a + d2) in anchor_set
            and (m := (a - u0) & mask) != 0 and m not in tried
        ]

    def _vote_magics(rem: list[int]) -> Counter[int]:
        step = max(1, len(rem) // (_MAX_SAMPLE_SLOTS * 2))
        dvals = list(dict.fromkeys(words[i] for i in rem[::step]))[:_MAX_SAMPLE_SLOTS]
        if len(dvals) < 2:
            dvals = list(dict.fromkeys(words[i] for i in rem))[:_MAX_SAMPLE_SLOTS]
        votes, probes = Counter(), 0
        for i, u_r in enumerate(dvals):
            for u_p in dvals[i + 1 :]:
                d = _signed_mod_delta(u_p, u_r, mask, half)
                if d == 0 or abs(d) > eff_span:
                    continue
                probes += 1
                if (lo_v := a_min - min(0, d)) <= (hi_v := a_max - max(0, d)):
                    for k in range(bisect_left(sorted_anchors, lo_v), bisect_right(sorted_anchors, hi_v)):
                        if ((a := sorted_anchors[k]) + d) in anchor_set and (m := (a - u_r) & mask):
                            votes[m] += 1
                if probes >= _MAX_PAIR_PROBES:
                    return votes
        return votes

    min_strong = max(1, int(min_cluster_size * min_anchor_ratio))
    all_clusters: list[MagicTableCluster] = []
    seen_keys: set[tuple[int, int, int]] = set()
    for raw_grp in raw_groups:
        for sub_grp in _split_by_alignment_and_gap(raw_grp, words, alignment, min_cluster_size, max_gap_slots):
            rem, tried = list(sub_grp), set()
            while len(rem) >= min_cluster_size and len({words[i] for i in rem}) >= min_distinct:
                best = _pick_best(_fast_cands(rem, tried), rem)
                if best is None:
                    top = [m for m, _ in _vote_magics(rem).most_common(16) if m and m not in tried]
                    if not top:
                        break
                    strong: dict[int, set[int]] = {}
                    for m in top:
                        hits_m = [(i, t) for i in rem if (t := (words[i] + m) & mask) in anchor_set and in_exec(t)]
                        if len({t for _, t in hits_m}) >= min_distinct and len(hits_m) >= min_strong:
                            strong[m] = {i for i, _ in hits_m}
                        else:
                            tried.add(m)
                    other = {m: set().union(*(s for om, s in strong.items() if om != m)) for m in strong}
                    best = _pick_best([m for m in top if m in strong], rem, other, tried)
                if best is None:
                    break
                c, mset = best
                tried.add(c.magic)
                rem = [i for i in rem if i not in mset]
                if (ck := (c.magic, c.table_start, c.table_end)) not in seen_keys:
                    seen_keys.add(ck)
                    all_clusters.append(c)
    return sorted(all_clusters, key=lambda c: (c.table_start, c.magic))


def _detect_arch_params(
    program: Any | None, seed_catalog: SeedCatalog | None, alignment: int | None
) -> tuple[int, Literal["little", "big"], int]:
    default_sz = 4 if seed_catalog and seed_catalog.arch.lower() in {"x86", "arm"} else 8
    sz = default_sz
    be: Any = False
    if program is not None:
        space = _call(_call(program, "getAddressFactory"), "getDefaultAddressSpace")
        sz = next((int(s) for s in (_call(program, "getDefaultPointerSize"), _call(space, "getPointerSize")) if s in (4, 8)), default_sz)
        be = next((r for c in (_call(program, "getMemory"), _call(program, "getLanguage")) if (r := _call(c, "isBigEndian")) is not None), False)
    byteorder: Literal["little", "big"] = "big" if bool(be) else "little"
    if alignment is not None:
        return sz, byteorder, alignment
    lang = _call(program, "getLanguage") if program is not None else None
    arch = (
        seed_catalog.arch.lower() if seed_catalog and seed_catalog.arch
        else str(_call(lang, "getProcessor") or _call(program, "getLanguageID") or _call(lang, "getLanguageID") or "").strip().lower()
    )
    if any(t in arch for t in ("x86", "i386", "amd64", "thumb")):
        return sz, byteorder, 2
    return sz, byteorder, (2 if sz == 4 else 4) if arch == "arm" or arch.startswith("arm:") else 4


def _gather_anchors(program: Any | None, seed_catalog: SeedCatalog | None) -> dict[int, str]:
    anchors = (
        {int(fn.entry): str(fn.name or f"FUN_{int(fn.entry):x}") for fn in seed_catalog.functions}
        if seed_catalog is not None else {}
    )
    fn_mgr = _call(program, "getFunctionManager") if program is not None else None
    fn_iter = (_call(fn_mgr, "getFunctions", True) or _call(fn_mgr, "getFunctionsNoStubs", True)) if fn_mgr else None
    for fn in fn_iter or ():
        if (offset := _call(_call(fn, "getEntryPoint"), "getOffset")) is None:
            continue
        va, name = int(offset), str(_call(fn, "getName", default="") or "")
        prev = anchors.get(va)
        if prev is None or ((not prev or prev.startswith("FUN_")) and name and not name.startswith("FUN_")):
            anchors[va] = name or f"FUN_{va:x}"
    return anchors


def _block_priority(name: str) -> tuple[int, str]:
    low = name.strip().lower()
    return (
        next((i for i, m in enumerate(_PRIORITY_DATA_BLOCKS) if m in low), len(_PRIORITY_DATA_BLOCKS)),
        low,
    )


def _read_ghidra_block_bytes(memory: Any, block: Any, start_addr: Any, size: int) -> bytes | None:
    if size <= 0:
        return b""
    for owner in (block, memory):
        if callable(get_bytes := getattr(owner, "getBytes", None)):
            buf = bytearray(size)
            try:
                res = get_bytes(start_addr, buf)
                if isinstance(res, (bytes, bytearray)):
                    return bytes(res[:size])
                if res is None or int(res) == size:
                    return bytes(buf)
            except Exception:
                pass
    if callable(read_fn := getattr(_call(block, "getData"), "read", None)):
        try:
            return bytes(raw) if isinstance(raw := read_fn(size), (bytes, bytearray)) else None
        except Exception:
            pass
    return None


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
    """Scan a program's constant/data blocks for magic-offset pointer tables."""
    ptr_size, byteorder, eff_alignment = _detect_arch_params(program, seed_catalog, alignment)
    anchors = _gather_anchors(program, seed_catalog)
    if len(anchors) < min(3, min_cluster_size):
        return {"clusters": [], "scanned_blocks": [], "total_clusters": 0}
    block_filter = {n.strip().lower() for n in block_names if n.strip()} if block_names is not None else None
    exec_ranges: list[tuple[int, int]] = []
    cand_blocks: list[tuple[tuple[int, str], str, int, bytes]] = []
    memory = _call(program, "getMemory") if program is not None else None
    min_bytes = min_cluster_size * ptr_size

    if memory is not None:
        for blk in list(_call(memory, "getBlocks", default=()) or ()):
            space = _call(_call(blk, "getStart"), "getAddressSpace")
            if (
                not bool(_call(blk, "isInitialized", default=False))
                or any(bool(_call(blk, m, default=False)) for m in ("isOverlay", "isExternalBlock"))
                or str(_call(blk, "getName", default="") or "").strip().upper() in {"EXTERNAL", "STACK", "OTHER", "HASH"}
                or (space is not None and any(bool(_call(space, m, default=False)) for m in ("isOverlaySpace", "isExternalSpace", "isStackSpace")))
            ):
                continue
            start_addr, size = _call(blk, "getStart"), int(_call(blk, "getSize", default=0) or 0)
            if start_addr is None or size <= 0:
                continue
            raw_va = _call(start_addr, "getOffset")
            if raw_va is None and (raw_va := _parse_hex_address(str(start_addr))) is None:
                continue
            start_va = int(raw_va)
            if bool(_call(blk, "isExecute", default=False)):
                exec_ranges.append((start_va, start_va + size))
                continue
            blk_name = str(_call(blk, "getName", default="") or f"block_0x{start_va:x}")
            if (
                not bool(_call(blk, "isRead", default=True))
                or not (min_bytes <= size <= max_block_bytes)
                or (block_filter is not None and blk_name.strip().lower() not in block_filter)
            ):
                continue
            mirrored = mirror.read_bytes(str(start_addr), size) if mirror is not None else None
            raw_data = (
                mirrored[1] if mirrored is not None and len(mirrored[1]) == size
                else _read_ghidra_block_bytes(memory, blk, start_addr, size)
            )
            if raw_data:
                cand_blocks.append((_block_priority(blk_name), blk_name, start_va, raw_data))
    elif mirror is not None:
        with mirror.lease() as mm:
            for idx, meta in enumerate(mirror.blocks if mm is not None else ()):
                if _is_overlay_block(meta) or not (min_bytes <= meta.size <= max_block_bytes):
                    continue
                if (start_va := _parse_hex_address(meta.start_text)) is None:
                    continue
                blk_name = f"mirror_{idx}_0x{start_va:x}"
                if block_filter is None or blk_name.lower() in block_filter:
                    cand_blocks.append((
                        _block_priority(blk_name), blk_name, start_va,
                        bytes(mm[meta.file_offset : meta.file_offset + meta.size]),
                    ))

    cand_blocks.sort(key=lambda item: (item[0], item[2]))
    scanned, clusters_out = [], []
    for _, blk_name, base_va, raw_data in cand_blocks:
        scanned.append(blk_name)
        found = solve_magic_offset_tables(
            raw_data, base_va, anchors, exec_ranges=exec_ranges or None, ptr_size=ptr_size,
            byteorder=byteorder, alignment=eff_alignment, min_cluster_size=min_cluster_size,
            min_anchor_ratio=min_anchor_ratio, max_span=max_span, max_gap_slots=max_gap_slots,
        )
        clusters_out.extend(replace(c, block_name=blk_name).to_dict() for c in found)
    return {"clusters": clusters_out, "scanned_blocks": scanned, "total_clusters": len(clusters_out)}
