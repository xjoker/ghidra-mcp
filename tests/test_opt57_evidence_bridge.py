"""Opt-57: generation-scoped evidence store, read-only RelocationOverlay, evidence-gated writeback."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from ghidra_mcp import evidence_store
from ghidra_mcp.patch_journal import get_patch_journal
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools import writes
from ghidra_mcp.tools._address import ToolInputError
from ghidra_mcp.tools.navigation import register_navigation_tools

import test_opt56_horizon_writeback as t56


@pytest.fixture(autouse=True)
def _clean(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(writes, "_address_set", t56._AddrSet.of)
    evidence_store.clear_evidence()
    yield
    evidence_store.clear_evidence()


_OVERLAY = {0x400008: {"target_va": 0x7F001000, "target_module": "libc.so", "target_offset": 0x1000}}


# ------------------------------- store ------------------------------------


def test_record_and_get_run_is_immutable() -> None:
    run = evidence_store.record_evidence_run(
        "p", source="unidbg", relocation_overlay=_OVERLAY, indirect_edges=[{"src": "0x1", "dst": "0x2"}], generation=3
    )
    assert evidence_store.get_evidence_run("p", run.run_id) is run
    assert run.evidence_level == "observed_partial" and run.generation == 3
    with pytest.raises(TypeError):
        run.relocation_overlay[1] = {}  # type: ignore[index]
    with pytest.raises(Exception):
        run.source = "static"  # type: ignore[misc]


def test_lru_cap_and_slot_cap_and_generation_isolation() -> None:
    runs = [evidence_store.record_evidence_run("p", generation=1) for _ in range(evidence_store.MAX_RUNS_PER_PROGRAM + 5)]
    assert evidence_store.get_evidence_run("p", runs[0].run_id) is None
    assert evidence_store.get_evidence_run("p", runs[-1].run_id) is runs[-1]
    big = {0x1000 + 8 * i: {"target_va": i} for i in range(evidence_store.MAX_OVERLAY_SLOTS + 100)}
    run = evidence_store.record_evidence_run("q", relocation_overlay=big, generation=1)
    assert len(run.relocation_overlay) == evidence_store.MAX_OVERLAY_SLOTS
    other = evidence_store.record_evidence_run("q", relocation_overlay=_OVERLAY, generation=2)
    assert evidence_store.get_evidence_run("q", run.run_id, generation=2) is None
    assert evidence_store.latest_evidence_run("q", generation=2) is other
    assert evidence_store.get_evidence_run("other-program", other.run_id) is None


def test_resolve_overlay_slots_and_level_never_upgraded() -> None:
    run = evidence_store.record_evidence_run("p", relocation_overlay=_OVERLAY, generation=1)
    assert evidence_store.resolve_overlay_slots("p", 0x400000, 0x10, run.run_id) == [
        {"slot_va": 0x400008, "target_va": 0x7F001000, "target_module": "libc.so", "evidence_level": "observed_partial"}
    ]
    assert evidence_store.resolve_overlay_slots("p", 0x400010, 0x10, run.run_id) == []
    assert evidence_store.weakest_level("proved_complete", "observed_partial") == "observed_partial"
    with pytest.raises(ValueError):
        evidence_store.normalize_level("bogus")


# ----------------------------- memory_read --------------------------------


class _API:
    def getCurrentProgram(self) -> object:
        return object()

    def toAddr(self, address: str) -> str | None:
        return address if address.startswith("0040") else None

    def getBytes(self, address: str, length: int) -> list[int]:
        return [-1, 0, 65, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13][:length]


class _WS:
    def get(self, program_id: str) -> _API:
        return _API()


def _memory_read() -> Any:
    reg = ToolRegistry()
    register_navigation_tools(reg, _WS())  # type: ignore[arg-type]
    return {t.name: t.handler for t in reg.enabled_tools()}["memory_read"]


def test_memory_read_default_has_no_overlay_key() -> None:
    res = _memory_read()("p", "00400000", 16)
    assert "overlay_slots" not in res


def test_memory_read_inline_overlay_preserves_raw_hex() -> None:
    read = _memory_read()
    base = read("p", "00400000", 16)
    res = read("p", "00400000", 16, relocation_overlay=[{"slot_va": "0x400008", "target_va": "0x7f001000", "target_module": "libc.so"}])
    assert res["hex"] == base["hex"]
    assert res["overlay_slots"] == [
        {"slot_va": 0x400008, "target_va": 0x7F001000, "target_module": "libc.so", "evidence_level": "observed_partial"}
    ]
    assert read("p", "00400000", 4, relocation_overlay=_OVERLAY)["overlay_slots"] == []


def test_memory_read_with_evidence_run_id() -> None:
    read = _memory_read()
    run = evidence_store.record_evidence_run("p", relocation_overlay=_OVERLAY, generation=1)
    base = read("p", "00400000", 16)
    res = read("p", "00400000", 16, evidence_run_id=run.run_id)
    assert res["hex"] == base["hex"]
    assert [s["slot_va"] for s in res["overlay_slots"]] == [0x400008]
    assert res["overlay_slots"][0]["evidence_level"] == "observed_partial"
    missing = read("p", "00400000", 16, evidence_run_id="nope")
    assert missing["overlay_slots"] == [] and "overlay_warning" in missing


# --------------------------- apply_deobfuscation --------------------------


def _edges() -> list[dict[str, Any]]:
    return [
        {"src": f"0x{t56._BR:x}", "dst": "0x101040"},
        {"src": f"0x{t56._PLAIN:x}", "dst": "0x101060"},
    ]


def test_apply_deobfuscation_consumes_run_without_upgrade(tmp_path: Path) -> None:
    prog = t56._deobf_program()
    apply_deobf, revert, _api, ws = t56._tools(prog, tmp_path)
    run = evidence_store.record_evidence_run("ev57", source="unidbg", indirect_edges=_edges(), generation=0)
    res = apply_deobf(program_id="ev57", evidence_run_id=run.run_id, evidence_level="proved_complete")
    assert res["evidence_level"] == "observed_partial"  # clamped, never upgraded
    assert res["evidence_run_id"] == run.run_id
    assert res["applied_refs"] == 1 and res["logical_edges"] == 1
    note = prog.listing.comments[(t56._PLAIN, "EOL")]
    assert note.startswith("[deobf:observed_partial] logical CFG edge -> ")
    assert "proved_complete" not in note
    op = get_patch_journal(ws).get_operation("ev57", res["op_id"])
    assert op is not None and op["added_refs"]
    assert all(r["evidence_level"] == "observed_partial" and r["evidence_run_id"] == run.run_id for r in op["added_refs"])
    rev = revert(program_id="ev57", op_id=res["op_id"])
    assert rev["reverted_notes"] == 1 and prog.listing.comments[(t56._PLAIN, "EOL")] is None


def test_apply_deobfuscation_explicit_level_and_legacy_default(tmp_path: Path) -> None:
    prog = t56._deobf_program()
    apply_deobf, _revert, _api, _ws = t56._tools(prog, tmp_path)
    res = apply_deobf(program_id="ev57b", edges=_edges(), evidence_level="proved_complete")
    assert res["evidence_level"] == "proved_complete"
    assert prog.listing.comments[(t56._PLAIN, "EOL")].startswith("[deobf:proved_complete] ")
    prog2 = t56._deobf_program()
    apply2, _r, _a, _w = t56._tools(prog2, tmp_path / "b")
    res2 = apply2(program_id="ev57c", edges=_edges())
    assert "evidence_level" not in res2
    assert prog2.listing.comments[(t56._PLAIN, "EOL")].startswith("[deobf] logical CFG edge -> ")


def test_apply_deobfuscation_rejects_bad_inputs(tmp_path: Path) -> None:
    prog = t56._deobf_program()
    apply_deobf, _revert, _api, _ws = t56._tools(prog, tmp_path)
    with pytest.raises(ToolInputError):
        apply_deobf(program_id="ev57d", edges=_edges(), evidence_level="certain")
    with pytest.raises(ToolInputError):
        apply_deobf(program_id="ev57d", evidence_run_id="missing")


def test_edge_level_preserved_as_weakest(tmp_path: Path) -> None:
    prog = t56._deobf_program()
    apply_deobf, _revert, _api, _ws = t56._tools(prog, tmp_path)
    edges = _edges()
    edges[1]["evidence_level"] = "heuristic"
    run = evidence_store.record_evidence_run("ev57e", evidence_level="proved_complete", indirect_edges=edges, generation=0, source="symexec")
    res = apply_deobf(program_id="ev57e", evidence_run_id=run.run_id)
    assert res["evidence_level"] == "heuristic"
