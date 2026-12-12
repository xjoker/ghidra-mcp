"""Bounded, thread-safe, generation-scoped static/dynamic evidence store.

Holds immutable :class:`EvidenceRun` records (emulation / symbolic / static) keyed by
``(program_id, program_generation)``. Purely in-memory; never touches ProgramDB or Ghidra
locks. Partial dynamic observations are never promoted to exhaustive proofs here.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
import threading
from types import MappingProxyType
from typing import Any, Mapping
import uuid

EVIDENCE_SOURCES = ("unidbg", "symexec", "static")
EVIDENCE_LEVELS = ("heuristic", "observed_partial", "proved_complete")
_LEVEL_RANK = {level: idx for idx, level in enumerate(EVIDENCE_LEVELS)}

MAX_RUNS_PER_PROGRAM = 32
MAX_OVERLAY_SLOTS = 4096
MAX_EDGES = 4096
MAX_DIRTY_REGIONS = 1024


def _parse_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip():
        try:
            return int(value.strip(), 0)
        except ValueError:
            return None
    return None


def normalize_level(level: str | None, *, default: str | None = None) -> str | None:
    if level is None:
        return default
    text = str(level).strip().lower()
    if text not in _LEVEL_RANK:
        raise ValueError("evidence_level 必须是 observed_partial、proved_complete 或 heuristic")
    return text


def weakest_level(*levels: str | None) -> str | None:
    """Return the weakest known level (never upgrades observed_partial)."""

    known = [lvl for lvl in levels if lvl in _LEVEL_RANK]
    if not known:
        return None
    return min(known, key=_LEVEL_RANK.__getitem__)


def normalize_overlay(overlay: Any, *, limit: int = MAX_OVERLAY_SLOTS) -> dict[int, dict[str, Any]]:
    """Normalize ``{va: {...}}`` or ``[{slot_va|va|address, target_va, ...}]`` into a bounded dict."""

    out: dict[int, dict[str, Any]] = {}
    if overlay is None:
        return out
    pairs: list[tuple[Any, Any]] = []
    if isinstance(overlay, Mapping):
        pairs = list(overlay.items())
    elif isinstance(overlay, (list, tuple)):
        for item in overlay:
            if not isinstance(item, Mapping):
                continue
            key = None
            for name in ("slot_va", "va", "address", "slot", "addr"):
                if item.get(name) is not None:
                    key = item[name]
                    break
            pairs.append((key, item))
    for key, item in pairs:
        if len(out) >= limit:
            break
        slot = _parse_int(key)
        if slot is None or not isinstance(item, Mapping):
            continue
        target_va = _parse_int(item.get("target_va"))
        if target_va is None:
            target_va = _parse_int(item.get("target"))
        entry: dict[str, Any] = {
            "target_va": target_va,
            "target_module": item.get("target_module"),
            "target_offset": _parse_int(item.get("target_offset")),
        }
        size = _parse_int(item.get("size"))
        entry["size"] = size if size and size > 0 else 8
        out[slot] = entry
    return out


@dataclass(frozen=True)
class EvidenceRun:
    run_id: str
    program_id: str
    generation: int
    source: str
    evidence_level: str
    relocation_overlay: Mapping[int, Mapping[str, Any]] = field(default_factory=dict)
    indirect_edges: tuple[Mapping[str, Any], ...] = ()
    dirty_regions: tuple[Mapping[str, Any], ...] = ()
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "program_id": self.program_id,
            "generation": self.generation,
            "source": self.source,
            "evidence_level": self.evidence_level,
            "relocation_overlay": {va: dict(v) for va, v in self.relocation_overlay.items()},
            "indirect_edges": [dict(e) for e in self.indirect_edges],
            "dirty_regions": [dict(r) for r in self.dirty_regions],
            "created_at": self.created_at,
        }


_LOCK = threading.Lock()
# program_id -> OrderedDict[(generation, run_id)] -> EvidenceRun (LRU order, oldest first)
_STORE: dict[str, OrderedDict[tuple[int, str], EvidenceRun]] = {}


def _current_generation(program_id: str) -> int:
    try:
        from . import search_index

        fn = getattr(search_index, "get_program_generation", None)
        return int(fn(program_id)) if callable(fn) else 0
    except Exception:
        return 0


def record_evidence_run(
    program_id: str,
    *,
    source: str = "unidbg",
    evidence_level: str = "observed_partial",
    relocation_overlay: Any = None,
    indirect_edges: list[dict[str, Any]] | None = None,
    dirty_regions: list[dict[str, Any]] | None = None,
    generation: int | None = None,
    run_id: str | None = None,
) -> EvidenceRun:
    src = str(source).strip().lower()
    if src not in EVIDENCE_SOURCES:
        raise ValueError("source 必须是 unidbg、symexec 或 static")
    level = normalize_level(evidence_level, default="observed_partial")
    assert level is not None
    gen = _current_generation(program_id) if generation is None else int(generation)
    edges = tuple(
        MappingProxyType(dict(e)) for e in list(indirect_edges or [])[:MAX_EDGES] if isinstance(e, Mapping)
    )
    regions = tuple(
        MappingProxyType(dict(r)) for r in list(dirty_regions or [])[:MAX_DIRTY_REGIONS] if isinstance(r, Mapping)
    )
    overlay = {
        va: MappingProxyType(entry) for va, entry in normalize_overlay(relocation_overlay).items()
    }
    run = EvidenceRun(
        run_id=run_id or uuid.uuid4().hex,
        program_id=program_id,
        generation=gen,
        source=src,
        evidence_level=level,
        relocation_overlay=MappingProxyType(overlay),
        indirect_edges=edges,
        dirty_regions=regions,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    with _LOCK:
        runs = _STORE.setdefault(program_id, OrderedDict())
        runs[(gen, run.run_id)] = run
        runs.move_to_end((gen, run.run_id))
        while len(runs) > MAX_RUNS_PER_PROGRAM:
            runs.popitem(last=False)
    return run


def get_evidence_run(
    program_id: str, run_id: str, generation: int | None = None
) -> EvidenceRun | None:
    with _LOCK:
        runs = _STORE.get(program_id)
        if not runs:
            return None
        for key in reversed(list(runs.keys())):
            if key[1] == run_id and (generation is None or key[0] == generation):
                runs.move_to_end(key)
                return runs[key]
    return None


def latest_evidence_run(program_id: str, generation: int | None = None) -> EvidenceRun | None:
    with _LOCK:
        runs = _STORE.get(program_id)
        if not runs:
            return None
        for key in reversed(list(runs.keys())):
            if generation is None or key[0] == generation:
                return runs[key]
    return None


def clear_evidence(program_id: str | None = None) -> None:
    with _LOCK:
        if program_id is None:
            _STORE.clear()
        else:
            _STORE.pop(program_id, None)


def overlay_slots_in_range(
    overlay: Mapping[int, Mapping[str, Any]],
    start_va: int,
    length: int,
    *,
    evidence_level: str = "observed_partial",
) -> list[dict[str, Any]]:
    """Slots from ``overlay`` overlapping ``[start_va, start_va + length)``, sorted by address."""

    end = start_va + max(int(length), 0)
    slots: list[dict[str, Any]] = []
    for slot_va in sorted(overlay):
        entry = overlay[slot_va]
        size = _parse_int(entry.get("size")) or 8
        if slot_va < end and slot_va + size > start_va:
            slots.append(
                {
                    "slot_va": slot_va,
                    "target_va": entry.get("target_va"),
                    "target_module": entry.get("target_module"),
                    "evidence_level": evidence_level,
                }
            )
    return slots


def resolve_overlay_slots(
    program_id: str, start_va: int, length: int, run_id: str | None = None
) -> list[dict[str, Any]]:
    """Runtime-resolved pointer slots overlapping the range (latest run if ``run_id`` is None)."""

    run = get_evidence_run(program_id, run_id) if run_id else latest_evidence_run(program_id)
    if run is None:
        return []
    return overlay_slots_in_range(
        run.relocation_overlay, start_va, length, evidence_level=run.evidence_level
    )
