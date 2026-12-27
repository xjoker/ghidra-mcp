"""Regression tests for PatchJournal, OLLVM strip/radar, falsify, ARM64 imm/const_prop, and triage client."""

from __future__ import annotations

import asyncio
import copy
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from ghidra_mcp import arm64_imm, const_prop, falsify, ollvm_radar, ollvm_strip, search_index, xref_cache
from ghidra_mcp.memory_cache import MappedBlockMeta, MemoryMirror
from ghidra_mcp.ollvm_radar import _ProvedGuardInt
from ghidra_mcp.ollvm_strip import BasicBlockNode, InstructionNode, simplify_linear_mba, strip_ollvm_cfg
from ghidra_mcp.patch_journal import PatchJournalError, get_patch_journal
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.runtime import GhidraRuntime, ProgramWorkspace
from ghidra_mcp.tools.navigation import ToolInputError
from ghidra_mcp.tools.reverse import register_reverse_tools
from ghidra_mcp.tools.writes import register_write_tools
from ghidra_triage_mcp.ghidra_client import GhidraMCPClient, GhidraMCPClientError, _parse_rpc_payload
from test_audit_core_locks import _FakeBlock, _make_fake_install_dir, _make_fake_pyghidra
from test_ollvm_strip import _build_synthetic_cff_blocks


# ---------------------------------------------------------------------------
# Batch 1: PatchJournal, transaction, writes.py, reverse.py
# ---------------------------------------------------------------------------


@pytest.fixture
def journal_env(tmp_path: Path):
    runtime = GhidraRuntime(_make_fake_install_dir(tmp_path), pyghidra_module=_make_fake_pyghidra())
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    binary = inputs / "t.so"
    binary.write_bytes(b"\x7fELF" + b"S" * 128)
    ws = ProgramWorkspace(
        runtime, project_location=tmp_path / "projects", input_root=inputs, program_idle_seconds=0
    )
    try:
        pid = ws.open(binary, analyze=False)
        program = ws.get(pid).getCurrentProgram()
        mem = program.getMemory()
        bss = _FakeBlock(".bss", 0x3000, bytes(64))
        bss.initialized = False
        mem._blocks.append(bss)
        mem.convertToInitialized = lambda blk, _v: setattr(blk, "initialized", True)
        reg = ToolRegistry(max_default_tools=None)
        register_write_tools(reg, ws)
        register_reverse_tools(reg, ws, SimpleNamespace())
        yield SimpleNamespace(
            ws=ws,
            pid=pid,
            program=program,
            mem=mem,
            journal=get_patch_journal(ws),
            apply=reg.get("apply_unpack").handler,
            revert=reg.get("revert_patch").handler,
            deobf=reg.get("apply_deobfuscation").handler,
            memory_patch=reg.get("memory_patch").handler,
            fn_create=reg.get("function_create").handler,
            fn_delete=reg.get("function_delete").handler,
        )
    finally:
        ws.close_all()


def _image(env: Any) -> list[tuple[bytes, bool]]:
    return [(bytes(b.buf), b.initialized) for b in env.mem.getBlocks()]


def _bytes(env: Any) -> list[bytes]:
    return [data for data, _ in _image(env)]


def _crash_at_save(env: Any, monkeypatch: pytest.MonkeyPatch, call: Any, *, durable: bool) -> None:
    before, captured, real_save = _image(env), {}, env.ws.save

    def _save(*args: Any, **kwargs: Any) -> Any:
        captured["journal"] = copy.deepcopy(env.journal._load_locked(env.pid))
        return real_save(*args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(env.ws, "save", _save)
        call()
    env.journal._save_locked(env.pid, captured["journal"])
    if not durable:
        for block, (data, initialized) in zip(env.mem.getBlocks(), before, strict=True):
            block.buf[:] = data
            block.initialized = initialized


SHAPES = {
    "plain": [{"vaddr": "0x2000", "data_hex": "cafebabe"}],
    "overlap": [
        {"vaddr": "0x2000", "data_hex": "01020304"},
        {"vaddr": "0x2002", "data_hex": "a1b2c3d4"},
    ],
    "bss": [{"vaddr": "0x3000", "data_hex": "11223344"}],
}


@pytest.mark.parametrize("shape", SHAPES)
@pytest.mark.parametrize("phase", ["apply", "revert"])
@pytest.mark.parametrize("durable", [False, True])
def test_every_crash_point_remains_revertable(journal_env, monkeypatch, shape, phase, durable) -> None:
    original, regions = _bytes(journal_env), SHAPES[shape]
    if phase == "apply":
        _crash_at_save(
            journal_env,
            monkeypatch,
            lambda: journal_env.apply(program_id=journal_env.pid, dirty_regions=regions),
            durable=durable,
        )
        op_id = journal_env.journal.find_unresolved_pending(journal_env.pid)[0]["op_id"]
    else:
        op_id = journal_env.apply(program_id=journal_env.pid, dirty_regions=regions)["op_id"]
        _crash_at_save(
            journal_env,
            monkeypatch,
            lambda: journal_env.revert(program_id=journal_env.pid, op_id=op_id),
            durable=durable,
        )

    assert journal_env.revert(program_id=journal_env.pid, op_id=op_id)["ok"] is True
    assert _bytes(journal_env) == original
    assert journal_env.journal.get_operation(journal_env.pid, op_id)["status"] == "reverted"
    assert journal_env.journal.find_unresolved_pending(journal_env.pid) == []
    assert journal_env.apply(program_id=journal_env.pid, dirty_regions=SHAPES["plain"])["ok"] is True


def test_revert_intent_durable_before_save_and_abort_on_save_fail(journal_env, monkeypatch) -> None:
    op_id = journal_env.apply(program_id=journal_env.pid, dirty_regions=SHAPES["plain"])["op_id"]
    patched = _bytes(journal_env)
    seen: list[str] = []

    def _fail(*_a: Any, **_k: Any) -> None:
        seen.append(journal_env.journal.get_operation(journal_env.pid, op_id)["status"])
        raise OSError("disk full")

    with monkeypatch.context() as m:
        m.setattr(journal_env.ws, "save", _fail)
        with pytest.raises(OSError, match="disk full"):
            journal_env.revert(program_id=journal_env.pid, op_id=op_id)
    assert seen == ["reverting"]
    assert _bytes(journal_env) == patched
    assert journal_env.journal.get_operation(journal_env.pid, op_id)["status"] == "applied"


def test_revert_retry_after_mark_reverted_failure(journal_env, monkeypatch) -> None:
    op_id = journal_env.apply(program_id=journal_env.pid, dirty_regions=SHAPES["plain"])["op_id"]

    def _fail_mark(*_a: Any, **_k: Any) -> None:
        raise OSError("journal I/O failed")

    with monkeypatch.context() as m:
        m.setattr(journal_env.journal, "mark_reverted", _fail_mark)
        with pytest.raises(OSError, match="journal I/O failed"):
            journal_env.revert(program_id=journal_env.pid, op_id=op_id)
    assert journal_env.revert(program_id=journal_env.pid, op_id=op_id)["ok"] is True
    assert journal_env.journal.get_operation(journal_env.pid, op_id)["reverted"] is True


def test_failed_undo_keeps_pending_op_revertable(journal_env, monkeypatch) -> None:
    original = _bytes(journal_env)

    def _fail(*_a: Any, **_k: Any) -> None:
        raise OSError("disk full")

    with monkeypatch.context() as m:
        m.setattr(journal_env.ws, "save", _fail)
        m.setattr(journal_env.program, "canUndo", lambda: False)
        with pytest.raises(RuntimeError):
            journal_env.apply(program_id=journal_env.pid, dirty_regions=SHAPES["plain"])
    pending = journal_env.journal.find_unresolved_pending(journal_env.pid)
    assert len(pending) == 1
    assert journal_env.revert(program_id=journal_env.pid, op_id=pending[0]["op_id"])["ok"] is True
    assert _bytes(journal_env) == original


def test_reverse_order_uses_seq_not_wall_clock(journal_env) -> None:
    first = journal_env.apply(
        program_id=journal_env.pid, dirty_regions=[{"vaddr": "0x2000", "data_hex": "01020304"}]
    )["op_id"]
    second = journal_env.apply(
        program_id=journal_env.pid, dirty_regions=[{"vaddr": "0x2002", "data_hex": "0304"}]
    )["op_id"]
    records = journal_env.journal._load_locked(journal_env.pid)
    records[first]["created_at"] = "2030-01-01T00:00:00Z"
    records[second]["created_at"] = "2020-01-01T00:00:00Z"
    journal_env.journal._save_locked(journal_env.pid, records)
    with pytest.raises(ToolInputError, match="逆序"):
        journal_env.revert(program_id=journal_env.pid, op_id=first)
    assert journal_env.revert(program_id=journal_env.pid, op_id=second)["ok"] is True
    assert journal_env.revert(program_id=journal_env.pid, op_id=first)["ok"] is True


def test_memory_patch_blocked_by_unresolved_pending_and_invalidates_before_save(journal_env, monkeypatch) -> None:
    _crash_at_save(
        journal_env,
        monkeypatch,
        lambda: journal_env.apply(program_id=journal_env.pid, dirty_regions=SHAPES["plain"]),
        durable=False,
    )
    with pytest.raises(PatchJournalError):
        journal_env.memory_patch(program_id=journal_env.pid, address="0x2000", bytes_hex="9090")

    op_id = journal_env.journal.find_unresolved_pending(journal_env.pid)[0]["op_id"]
    journal_env.revert(program_id=journal_env.pid, op_id=op_id)

    events: list[str] = []
    real_save = journal_env.ws.save
    monkeypatch.setattr(journal_env.ws, "invalidate_xref_cache", lambda _pid: events.append("xref"))
    monkeypatch.setattr(journal_env.ws, "mark_memory_mirror_dirty", lambda _pid: events.append("dirty"), raising=False)
    monkeypatch.setattr(journal_env.ws, "clear_memory_mirror_dirty", lambda _pid: events.append("clear"), raising=False)
    monkeypatch.setattr(journal_env.ws, "patch_memory_mirror", lambda *_a: True)

    def _spy_save(pid: str, **kw: Any) -> Any:
        events.append(f"save:preserve_idx={kw.get('preserve_search_index')}")
        return real_save(pid, **kw)

    monkeypatch.setattr("ghidra_mcp.tools.reverse._redisassemble", lambda *_a: (True, []))
    monkeypatch.setattr(journal_env.ws, "save", _spy_save)
    journal_env.memory_patch(program_id=journal_env.pid, address="0x2000", bytes_hex="9090")
    assert events == ["xref", "dirty", "save:preserve_idx=False", "clear"]


def test_apply_deobfuscation_honours_evidence_status_and_advisory(journal_env) -> None:
    out = journal_env.deobf(
        program_id=journal_env.pid,
        dry_run=True,
        evidence_level="proved_complete",
        edges=[
            {"src": "0x1000", "dst": "0x1010", "status": "conditional", "evidence": "inferred"},
            {"src": "0x1000", "dst": "0x1020", "status": "bcf_pruned", "evidence": "inferred"},
        ],
        indirect_branches=[{"br_addr": "0x1004", "resolved_targets": ["0x1030"], "advisory": True}],
    )
    assert out["evidence_level"] == "heuristic"
    assert len(out["planned_refs"]) + len(out["planned_logical_edges"]) == 1
    assert (out["skipped_pruned_edges"], out["skipped_advisory_edges"]) == (1, 1)


def test_deferred_function_create_invalidates_decompile_cache(journal_env, monkeypatch) -> None:
    called: list[str] = []
    api = journal_env.ws.get(journal_env.pid)
    monkeypatch.setattr(api, "getFunctionContaining", lambda _a: None)
    monkeypatch.setattr(journal_env.ws, "invalidate_decompile_cache", lambda pid: called.append(pid))
    out = journal_env.fn_create(program_id=journal_env.pid, address="0x1020", name="f_def", defer_save=True)
    assert out["save_deferred"] is True
    assert called == [journal_env.pid]


def test_failed_function_delete_invalidates_search_index(journal_env, monkeypatch) -> None:
    api = journal_env.ws.get(journal_env.pid)
    monkeypatch.setattr(api, "getFunctionContaining", lambda _a: None)
    journal_env.fn_create(program_id=journal_env.pid, address="0x1020", name="f_del")
    invalidated: list[str] = []
    monkeypatch.setattr(journal_env.ws, "invalidate_search_index", lambda pid: invalidated.append(pid))
    monkeypatch.setattr(journal_env.ws, "save", lambda *_a, **_k: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError, match="disk full"):
        journal_env.fn_delete(program_id=journal_env.pid, address="0x1020")
    assert invalidated == [journal_env.pid]


# ---------------------------------------------------------------------------
# Batch 2: OLLVM strip & radar soundness
# ---------------------------------------------------------------------------


def _block(start: int, code: list[tuple[str, str]], succs: tuple[int, ...] = ()) -> BasicBlockNode:
    insns = tuple(
        InstructionNode(address=start + i * 4, mnemonic=mn, operands=ops, text=f"{mn} {ops}".strip())
        for i, (mn, ops) in enumerate(code)
    )
    return BasicBlockNode(
        address=start, end_address=start + 4 * len(code), successors=succs, instructions=insns
    )


def _branch(code: list[tuple[str, str]], guards: Any) -> Any:
    return strip_ollvm_cfg(
        [_block(0x3000, code, (0x3100, 0x3200)), _block(0x3100, [("RET", "")]), _block(0x3200, [("RET", "")])],
        zero_write_bss_guards=guards,
    )


def _pruned(res: Any) -> set[int | None]:
    return {e.dst for e in res.recovered_edges if e.status == "bcf_pruned"}


def test_guard_result_does_not_leak_to_unrelated_state_csel() -> None:
    blocks = [b for b in _build_synthetic_cff_blocks() if b.address != 0x2000]
    blocks.append(_block(0x2000, [
        ("ADRP", "x11, #0x404000"), ("LDR", "w12, [x11, #0x10]"), ("CMP", "w12, #0"),
        ("CSEL", "w14, w13, w15, eq"),
        ("CMP", "w0, #0"),
        ("MOVZ", "w9, #0x4444"), ("MOVK", "w9, #0x3333, LSL #16"),
        ("MOVZ", "w10, #0x6666"), ("MOVK", "w10, #0x5555, LSL #16"),
        ("CSEL", "w8, w9, w10, eq"), ("B", "0x1010"),
    ], (0x1010,)))
    res = strip_ollvm_cfg(blocks, zero_write_bss_guards={0x404010})
    edges = {(e.dst, e.status) for e in res.recovered_edges if e.src == 0x2000}
    assert edges == {(0x2100, "conditional"), (0x2200, "conditional")}


def test_add_lsl12_and_cmp_shift_are_handled_soundly() -> None:
    res1 = _branch([
        ("ADRP", "x8, #0x200000"), ("ADD", "x8, x8, #0x10, LSL #12"),
        ("LDR", "w8, [x8]"), ("CMP", "w8, #0"), ("B.EQ", "0x3100"),
    ], {0x200010})
    assert _pruned(res1) == set()

    res2 = _branch([
        ("ADRP", "x11, #0x200000"), ("LDR", "w8, [x11, #0x10]"),
        ("MOVZ", "w9, #1"), ("ADD", "w9, w9, w8"),
        ("CMP", "w9, #1, LSL #12"), ("B.EQ", "0x3100"),
    ], {0x200010})
    assert 0x3200 not in _pruned(res2)


def test_mixed_proved_and_unproved_guards_never_claim_proved_complete() -> None:
    res = _branch([
        ("ADRP", "x11, #0x200000"), ("LDR", "w8, [x11, #0x10]"), ("LDR", "w9, [x11, #0x20]"),
        ("ORR", "w10, w8, w9"), ("CBNZ", "w10, 0x3100"),
    ], [_ProvedGuardInt(0x200010, 4), 0x200020])
    assert _pruned(res) == {0x3100}
    assert {e.evidence for e in res.recovered_edges if e.src == 0x3000} == {"inferred"}


@pytest.mark.parametrize("store", [
    [("STR", "w1, [x9, #0x8]!")],
    [("ADD", "x9, x9, #0x8"), ("STR", "w1, [x9], #4")],
    [("STR", "q0, [x9]")],
    [("STP", "d0, d1, [x9]")],
    [("ADD", "x9, x9, #0x8"), ("STURB", "w1, [x9]")],
    [("ADD", "x9, x9, #0x8"), ("LDADDAL", "w1, w0, [x9]")],
    [("ADD", "x9, x9, #0x8"), ("SWPAL", "w1, w0, [x9]")],
])
def test_every_store_form_disqualifies_guard(store) -> None:
    res = _branch([
        ("ADRP", "x9, #0x200000"), *store,
        ("ADRP", "x10, #0x200000"), ("LDR", "w8, [x10, #0x8]"),
        ("CMP", "w8, #0"), ("B.EQ", "0x3100"),
    ], {0x200008})
    assert _pruned(res) == set()


def test_overlapping_stp_invalidates_state_slot() -> None:
    block = _block(0x1000, [
        ("MOVZ", "w9, #0x2222"), ("STR", "w9, [sp, #0x10]"), ("STP", "x0, x1, [sp, #0x8]"),
    ])
    res = ollvm_strip._eval_block_local(block, None, "[sp, #0x10]", set(), {})
    assert res.state_written is True and res.state_value is None


def test_duplicate_dispatcher_constant_drops_conflict() -> None:
    blocks = [b for b in _build_synthetic_cff_blocks() if b.address != 0x1080]
    blocks.append(_block(0x1080, [
        ("MOVZ", "w9, #0x2222"), ("MOVK", "w9, #0x1111, LSL #16"),
        ("CMP", "w8, w9"), ("B.EQ", "0x2300"), ("B", "0x1010"),
    ], (0x2300, 0x1010)))
    res = strip_ollvm_cfg(blocks)
    assert not any(e.src == 0x1000 and e.dst == 0x2300 for e in res.recovered_edges)


def test_nonlinear_mba_rejected_even_if_samples_match() -> None:
    roots = sorted({v[0] for v in ollvm_strip._MBA_VERIFY_VECTORS} | {0, 1})
    expr = "x + " + "*".join(f"(x - {r})" for r in roots)
    res = simplify_linear_mba(expr)
    assert res["verified"] is False and res["simplified"] == expr


def test_radar_data_escape_downgrades_later_fields_and_non_arm64_not_proved(tmp_path: Path) -> None:
    xc_path = tmp_path / "x.mcp_xrefs.bin"
    # 0x200000 has KIND_DATA escape; 0x200010 has 5 KIND_READ from valid ARM64 LDR w8, [x9]
    edges = [(0x1000, 0x200000, xref_cache.KIND_DATA)] + [
        (0x1004 + 4 * i, 0x200010, xref_cache.KIND_READ) for i in range(5)
    ]
    xref_cache.write_xref_cache(xc_path, edges)
    code = b"".join((0xB9400128).to_bytes(4, "little") for _ in range(16))  # LDR w8, [x9]
    xc = xref_cache.open_existing_xref_cache(xc_path)
    assert xc is not None
    try:
        rep_arm64 = ollvm_radar.find_zero_write_bss_guards(
            xc, bss_ranges=[(0x200000, 0x200100)], raw_code=(code, 0x1000), min_reads=5, arch="arm64"
        )
        assert len(rep_arm64.guards) == 1
        assert rep_arm64.guards[0].address == 0x200010
        assert rep_arm64.guards[0].proved_zero_write is False

        rep_x86 = ollvm_radar.find_zero_write_bss_guards(
            xc, bss_ranges=[(0x200010, 0x200100)], raw_code=(code, 0x1000), min_reads=5, arch="x86"
        )
        assert len(rep_x86.guards) == 1
        assert rep_x86.guards[0].proved_zero_write is False
    finally:
        xc.close()


# ---------------------------------------------------------------------------
# Batch 3: Falsify, ARM64 imm / const_prop, Triage client
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(("word", "reg"), [
    (0xB8210040, 0),   # LDADD w1, w0, [x2]
    (0x99400020, 0),   # LDAPUR w0, [x1]
    (0x4CDF7000, 0),   # LD1 {v0.16b}, [x0], #16
    (0xB8004501, 8),   # STR w1, [x8], #4
])
def test_extra_gpr_clobbers_seen_by_both_scanners(word: int, reg: int) -> None:
    assert arm64_imm._overwrites_gpr(word, reg) is True
    regs: dict[int, Any] = {reg: object()}
    const_prop._clear_written_gprs_for_unhandled(regs, word)
    assert reg not in regs


def test_constant_used_before_overwrite_is_found() -> None:
    words = (0x52824680, 0xB90003E0, 0x11000400)  # MOVZ w0,#0x1234; STR w0,[sp]; ADD w0,w0,#1
    code, hits = b"".join(w.to_bytes(4, "little") for w in words), {}
    arm64_imm._trace_from_move_wide(
        code, insn_off=0, buf_start=0, buf_end=len(code), base_address=0x1000,
        address_template="0x1000", window=8, direct_targets={0x1234},
        cmn_targets_32=set(), cmn_targets_64=set(), raw_hits=hits,
    )
    assert 0x1000 in hits


def test_falsify_incomplete_or_unmeasured_never_stops_loss() -> None:
    res = falsify.falsify_constant(
        "0x1234", raw_hits=0, split_imm_hits=0, incomplete_reasons=("raw_scan_truncated",)
    )
    assert res["stop_loss"] is False and res["verdict"] == falsify.FalsifyVerdict.UNDERDETERMINED
    blob = falsify.falsify_blob(
        bytes(range(256)) * 4, address="0x5000", unmeasured_channels=("nearby_xrefs",)
    )
    assert blob["stop_loss"] is False and blob["verdict"] == falsify.FalsifyVerdict.UNDERDETERMINED


def _triage_client(on_call: Any) -> GhidraMCPClient:
    def handle(req: httpx.Request) -> httpx.Response:
        msg = json.loads(req.content)
        if msg["method"] == "initialize":
            return httpx.Response(
                200, headers={"Mcp-Session-Id": "s"}, json={"jsonrpc": "2.0", "id": msg["id"], "result": {}}
            )
        return httpx.Response(202) if "id" not in msg else on_call(msg)

    return GhidraMCPClient(
        base_url="http://t/mcp",
        auth_token="x",
        http_client=httpx.AsyncClient(transport=httpx.MockTransport(handle)),
    )


def test_triage_client_no_retry_after_200_and_resilient_parsing() -> None:
    calls: list[dict[str, Any]] = []

    def on_call(msg: dict[str, Any]) -> httpx.Response:
        calls.append(msg)
        body = json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": {}})
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, text=f"data: {body}\n")

    with pytest.raises(GhidraMCPClientError):
        asyncio.run(_triage_client(on_call).call_tool("edit", {}))
    assert len(calls) == 1

    text = 'data: {bad\n\ndata: {"jsonrpc":"2.0","id":1,"result":{}}\n\n'
    assert _parse_rpc_payload(text, expected_id=1, content_type="text/event-stream")["id"] == 1

    bad = lambda _m: httpx.Response(200, headers={"content-type": "application/json"}, text="{bad")
    assert "decompile" in asyncio.run(_triage_client(bad).list_tools())
