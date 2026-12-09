"""Cross-program binary diff engine tests (4-pass matcher, zero-dual-lock, tool registration)."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

from ghidra_mcp.binary_diff import (
    FunctionFeature,
    ProgramDiffSnapshot,
    _parse_snapshot_tsv,
    diff_programs,
    diff_snapshots,
)
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.diff import register_diff_tools
from ghidra_mcp.tools.navigation import ToolInputError


def _fn(
    address: str,
    name: str,
    *,
    canonical_name: str | None = None,
    size: int = 64,
    norm_hash: str = "h_default",
    callees: tuple[str, ...] = (),
    callers: tuple[str, ...] = (),
    strings: tuple[str, ...] = (),
    imports: tuple[str, ...] = (),
    signature: str = "",
) -> FunctionFeature:
    if canonical_name is None:
        canonical_name = "" if name.startswith(("FUN_", "sub_")) else name
    return FunctionFeature(
        address=address,
        name=name,
        canonical_name=canonical_name,
        size=size,
        norm_hash=norm_hash,
        callees=callees,
        callers=callers,
        strings=strings,
        imports=imports,
        signature=signature,
    )


def test_pass1_exact_name_match_and_ignores_auto_names() -> None:
    old = ProgramDiffSnapshot(
        "old",
        (
            _fn("0x1000", "verify_cert", size=120, norm_hash="h_old_1", strings=("ok",)),
            _fn("0x2000", "unchanged_helper", size=40, norm_hash="h_same"),
            # Auto-generated names with same literal string must NOT match via Pass 1
            _fn("0x3000", "FUN_00003000", canonical_name="FUN_00003000", size=80, norm_hash="h_a"),
            _fn("0x4000", "sub_4000", canonical_name="sub_4000", size=80, norm_hash="h_b"),
        ),
    )
    new = ProgramDiffSnapshot(
        "new",
        (
            _fn(
                "0x9000",
                "verify_cert",
                size=148,
                norm_hash="h_new_1",
                strings=("ok", "cert_pin_fail"),
            ),
            _fn("0x9500", "unchanged_helper", size=40, norm_hash="h_same"),
            _fn("0x3000", "FUN_00003000", canonical_name="FUN_00003000", size=80, norm_hash="h_c"),
            _fn("0x4000", "sub_4000", canonical_name="sub_4000", size=80, norm_hash="h_d"),
        ),
    )

    res = diff_snapshots(old, new, include_unchanged=True)
    summary = res["summary"]
    assert summary["matched_count"] == 2
    assert summary["by_match_method"] == {"exact_name": 2}
    assert summary["modified_count"] == 1
    assert summary["unchanged_count"] == 1
    assert summary["added_count"] == 2
    assert summary["removed_count"] == 2

    modified = [c for c in res["changes"] if c["diff_kind"] == "modified"]
    assert len(modified) == 1
    assert modified[0]["name"] == "verify_cert"
    assert modified[0]["old_address"] == "0x1000"
    assert modified[0]["new_address"] == "0x9000"
    assert modified[0]["match_method"] == "exact_name"
    assert modified[0]["added_strings"] == ["cert_pin_fail"]


def test_pass2_unique_hash_anchors_shifted_stripped_and_skips_duplicate_thunks() -> None:
    old = ProgramDiffSnapshot(
        "old",
        (
            # Shifted stripped function with globally unique hash
            _fn("0x1000", "FUN_00001000", size=200, norm_hash="unique_crypto_hash"),
            # Two identical thunks sharing the same hash
            _fn("0x2000", "FUN_00002000", size=16, norm_hash="dup_thunk_hash"),
            _fn("0x2010", "FUN_00002010", size=16, norm_hash="dup_thunk_hash"),
        ),
    )
    new = ProgramDiffSnapshot(
        "new",
        (
            # Address shifted by +0x50000
            _fn("0x51000", "FUN_00051000", size=200, norm_hash="unique_crypto_hash"),
            # Thunks with duplicate hash must NOT be falsely anchored in Pass 2
            _fn("0x52000", "FUN_00052000", size=16, norm_hash="dup_thunk_hash"),
            _fn("0x52010", "FUN_00052010", size=16, norm_hash="dup_thunk_hash"),
        ),
    )

    res = diff_snapshots(old, new, include_unchanged=True)
    summary = res["summary"]
    assert summary["matched_count"] == 1
    assert summary["by_match_method"] == {"unique_hash": 1}
    assert summary["unchanged_count"] == 1
    assert summary["added_count"] == 2
    assert summary["removed_count"] == 2

    unchanged = [c for c in res["changes"] if c["diff_kind"] == "unchanged"]
    assert len(unchanged) == 1
    assert unchanged[0]["old_address"] == "0x1000"
    assert unchanged[0]["new_address"] == "0x51000"
    assert unchanged[0]["match_method"] == "unique_hash"


def test_pass3_call_graph_propagation_matches_modified_callee_and_skips_high_degree_hub() -> None:
    # Anchor A calls stripped modified callee C.
    # Hub H has degree 70 (> 64) and calls stripped function X_old / X_new; H must NOT propagate!
    hub_old_callers = tuple(f"0xA{i:03x}" for i in range(69))
    hub_new_callers = tuple(f"0xB{i:03x}" for i in range(69))

    old = ProgramDiffSnapshot(
        "old",
        (
            _fn(
                "0x1000",
                "auth_dispatch",
                size=100,
                norm_hash="h_anchor",
                callees=("0x1100",),
            ),
            _fn(
                "0x1100",
                "FUN_00001100",
                size=160,
                norm_hash="h_callee_old",
                callers=("0x1000",),
                strings=("token_check",),
            ),
            _fn(
                "0x5000",
                "log_hub",
                size=64,
                norm_hash="h_hub",
                callees=("0x5100",),
                callers=hub_old_callers,
            ),
            _fn(
                "0x5100",
                "FUN_00005100",
                size=96,
                norm_hash="h_under_hub_old",
                callers=("0x5000",),
            ),
        ),
    )
    new = ProgramDiffSnapshot(
        "new",
        (
            _fn(
                "0x2000",
                "auth_dispatch",
                size=100,
                norm_hash="h_anchor",
                callees=("0x2100",),
            ),
            _fn(
                "0x2100",
                "FUN_00002100",
                size=176,
                norm_hash="h_callee_new",
                callers=("0x2000",),
                strings=("token_check", "bounds_guard"),
            ),
            _fn(
                "0x6000",
                "log_hub",
                size=64,
                norm_hash="h_hub",
                callees=("0x6100",),
                callers=hub_new_callers,
            ),
            _fn(
                "0x6100",
                "FUN_00006100",
                size=96,
                norm_hash="h_under_hub_new",
                callers=("0x6000",),
            ),
        ),
    )

    res = diff_snapshots(old, new)
    summary = res["summary"]
    # auth_dispatch + log_hub matched by exact_name; FUN_00001100 -> FUN_00002100 by call_graph;
    # FUN_00005100 / FUN_00006100 NOT matched because log_hub has degree 70 > 64!
    assert summary["by_match_method"] == {"call_graph": 1, "exact_name": 2}
    assert summary["modified_count"] == 1
    assert summary["added_count"] == 1
    assert summary["removed_count"] == 1

    modified = [c for c in res["changes"] if c["diff_kind"] == "modified"]
    assert len(modified) == 1
    assert modified[0]["old_address"] == "0x1100"
    assert modified[0]["new_address"] == "0x2100"
    assert modified[0]["match_method"] == "call_graph"


def test_pass4_bounded_fuzzy_match_uses_jaccard_and_skips_oversized_buckets() -> None:
    old = ProgramDiffSnapshot(
        "old",
        (
            _fn("0x1000", "anchor_callee", size=32, norm_hash="h_anc"),
            _fn(
                "0x2000",
                "FUN_00002000",
                size=200,
                norm_hash="h_fuzzy_old",
                callees=("0x1000",),
                strings=("x-sign", "hmac-sha256"),
                imports=("CC_SHA256",),
            ),
        ),
    )
    new = ProgramDiffSnapshot(
        "new",
        (
            _fn("0x9000", "anchor_callee", size=32, norm_hash="h_anc"),
            _fn(
                "0x8000",
                "FUN_00008000",
                size=220,
                norm_hash="h_fuzzy_new",
                callees=("0x9000",),
                strings=("x-sign", "hmac-sha256", "nonce"),
                imports=("CC_SHA256",),
            ),
        ),
    )
    res = diff_snapshots(old, new)
    assert res["summary"]["by_match_method"] == {"exact_name": 1, "fuzzy": 1}
    assert res["summary"]["modified_count"] == 1
    assert res["changes"][0]["match_method"] == "fuzzy"
    assert res["changes"][0]["old_address"] == "0x2000"
    assert res["changes"][0]["new_address"] == "0x8000"


def test_sequential_single_lock_discipline_never_holds_two_locks() -> None:
    events: list[tuple[str, str]] = []
    held: set[str] = set()
    max_simultaneous = 0

    class _TrackingLocks:
        @contextmanager
        def hold_read(self, program_id: str) -> Iterator[None]:
            nonlocal max_simultaneous
            assert not held, f"Dual lock detected! Already holding {held}, acquiring {program_id}"
            held.add(program_id)
            max_simultaneous = max(max_simultaneous, len(held))
            events.append(("acquire", program_id))
            try:
                yield
            finally:
                held.remove(program_id)
                events.append(("release", program_id))

    class _MockFn:
        def __init__(self, ep: str, name: str, sig: str, size: int) -> None:
            self._ep = ep
            self._name = name
            self._sig = sig
            self.size = size

        def getEntryPoint(self) -> str:
            return self._ep

        def getName(self) -> str:
            return self._name

        def getSignature(self) -> str:
            return self._sig

    class _MockWorkspace:
        def __init__(self, data: dict[str, list[_MockFn]]) -> None:
            self._data = data

        def get(self, program_id: str) -> Any:
            assert program_id in held, f"Accessed {program_id} without holding its read lock!"
            fns = self._data[program_id]

            class _FM:
                def getFunctions(self, _forward: bool) -> list[_MockFn]:
                    return fns

            class _Prog:
                def getFunctionManager(self) -> _FM:
                    return _FM()

            class _Api:
                def getCurrentProgram(self) -> _Prog:
                    return _Prog()

            return _Api()

    ws = _MockWorkspace(
        {
            "prog_A": [_MockFn("0x1000", "check_auth", "int()", 64)],
            "prog_B": [_MockFn("0x1000", "check_auth", "int(int)", 96)],
        }
    )
    locks = _TrackingLocks()
    res = diff_programs(ws, "prog_A", "prog_B", program_locks=locks)

    assert max_simultaneous == 1
    assert events == [
        ("acquire", "prog_A"),
        ("release", "prog_A"),
        ("acquire", "prog_B"),
        ("release", "prog_B"),
    ]
    assert res["summary"]["modified_count"] == 1


def test_deterministic_ranking_prioritizes_security_and_large_deltas() -> None:
    old = ProgramDiffSnapshot(
        "old",
        (
            _fn("0x1000", "ui_label_layout", size=64, norm_hash="h1"),
            _fn("0x2000", "tls_cert_verify", size=128, norm_hash="h2", strings=("x509",)),
        ),
    )
    new = ProgramDiffSnapshot(
        "new",
        (
            _fn("0x1000", "ui_label_layout", size=68, norm_hash="h1_mod"),
            _fn(
                "0x2000",
                "tls_cert_verify",
                size=256,
                norm_hash="h2_mod",
                strings=("x509", "pinning_bypass_guard"),
                imports=("SecTrustEvaluateWithError",),
            ),
            _fn("0x3000", "render_footer", size=32, norm_hash="h3"),
        ),
    )

    res1 = diff_snapshots(old, new)
    res2 = diff_snapshots(old, new)
    assert res1 == res2

    names = [c["name"] for c in res1["changes"]]
    assert names[0] == "tls_cert_verify"
    assert res1["changes"][0]["change_score"] > res1["changes"][1]["change_score"]


def test_register_diff_tools_workspace_scope_and_validation() -> None:
    reg = ToolRegistry(max_default_tools=None)

    class _EmptyWs:
        def get(self, program_id: str) -> Any:
            class _FM:
                def getFunctions(self, _forward: bool) -> list[Any]:
                    return []

            class _Prog:
                def getFunctionManager(self) -> _FM:
                    return _FM()

            return _Prog()

    register_diff_tools(reg, _EmptyWs(), program_locks=None)
    tool = reg.get("program_diff")
    assert tool is not None
    assert tool.scope == "workspace"

    with pytest.raises(ToolInputError, match="program_id 不能为空"):
        tool.handler(program_id="", compare_program_id="p2")
    with pytest.raises(ToolInputError, match="compare_program_id 不能为空"):
        tool.handler(program_id="p1", compare_program_id="")
    with pytest.raises(ToolInputError, match="不能相同"):
        tool.handler(program_id="p1", compare_program_id="p1")
    with pytest.raises(ToolInputError, match="limit"):
        tool.handler(program_id="p1", compare_program_id="p2", limit=0)
    with pytest.raises(ToolInputError, match="offset"):
        tool.handler(program_id="p1", compare_program_id="p2", offset=-1)

    ok = tool.handler(program_id="p1", compare_program_id="p2")
    assert ok["summary"]["old_function_count"] == 0
    assert ok["summary"]["new_function_count"] == 0


def test_parse_snapshot_tsv_and_java_exporter_source(tmp_path: Path) -> None:
    tsv = tmp_path / "snap.tsv"
    tsv.write_text(
        "00001000\tverify_sig\t128\tabcdef0123456789\t00001200,00001300\t00000900\thello\\tworld,ok\tCC_SHA256,memcpy\n"
        "00002000\tFUN_00002000\t32\t1122334455667788\t\t00001000\t\t\n",
        encoding="utf-8",
    )
    snap = _parse_snapshot_tsv("p1", tsv)
    assert snap.program_id == "p1"
    assert len(snap.functions) == 2
    f0 = snap.functions[0]
    assert f0.address == "00001000"
    assert f0.canonical_name == "verify_sig"
    assert f0.size == 128
    assert f0.norm_hash == "abcdef0123456789"
    assert f0.callees == ("00001200", "00001300")
    assert f0.callers == ("00000900",)
    assert f0.strings == ("hello\tworld", "ok")
    assert f0.imports == ("CC_SHA256", "memcpy")
    assert snap.functions[1].canonical_name == ""

    java_path = (
        Path(__file__).resolve().parents[1]
        / "docker"
        / "ghidra-patch"
        / "ghidra"
        / "mcp"
        / "FastDiffSnapshotExporter.java"
    )
    java_src = " ".join(java_path.read_text(encoding="utf-8").split())
    assert "public final class FastDiffSnapshotExporter" in java_src
    assert "exportSnapshot( Program program, File outTsv, AtomicBoolean cancelled)" in java_src or (
        "exportSnapshot(Program program, File outTsv, AtomicBoolean cancelled)" in java_src
    )
    assert "exportSnapshot(Program program, File outTsv)" in java_src
    assert "200_000L" in java_src
    assert "2047L" in java_src
