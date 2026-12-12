"""Contract tests for the <=10-tool AI-Native MCP facade, ghidra_exec Code Mode,
lock-free post_unlock_enricher + circuit breaker, CSR micro-fingerprints, 6 multi-head
triage presets, 2-stage rank funnel, patch_diff, and 5 MCP lifecycle prompts."""

from __future__ import annotations

import asyncio
import inspect
from pathlib import Path
import time
from typing import Any

import pytest

from ghidra_mcp.catalog import build_default_registry
from ghidra_mcp.concurrency import ProgramLocks
from ghidra_mcp.registry import MAX_DEFAULT_TOOLS, ToolDefinition, ToolRegistry
from ghidra_mcp.search_index import build_sqlite_from_tsvs
from ghidra_mcp.server import (
    InternalToolRunner,
    PostUnlockCircuitBreaker,
    create_mcp_app,
)
from ghidra_mcp.triage_enrichers import enrich_decompile_outline
from ghidra_mcp.triage_plugin import (
    DecisionResult,
    ProgramSemanticCache,
    TriagePlugin,
    TriagePluginConfig,
    build_csr_micro_fingerprints,
)
from ghidra_mcp.triage_presets import (
    PRESET_REGISTRY,
    build_preset,
    list_presets,
    strip_decompile_boilerplate,
)
from ghidra_mcp.xref_cache import KIND_CALL, KIND_DATA, write_xref_cache


# ---------------------------------------------------------------------------
# Shared test doubles
# ---------------------------------------------------------------------------


class _StubDecisionClient:
    def __init__(self, resolver) -> None:
        self.resolver = resolver
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def evaluate(
        self,
        shared_input: str,
        questions: dict[str, Any],
        **_kwargs: Any,
    ) -> DecisionResult:
        self.calls.append((shared_input, dict(questions)))
        answers = self.resolver(shared_input, questions)
        return DecisionResult(
            answers=answers,
            input_tokens=80,
            output_tokens=0,
            requests_made=1,
        )

    def close(self) -> None:
        return None


class _FakeFn:
    def __init__(self, ep: str, name: str, sig: str = "void()") -> None:
        self._ep = ep
        self._name = name
        self._sig = sig

    def getEntryPoint(self) -> str:
        return self._ep

    def getName(self) -> str:
        return self._name

    def getSignature(self) -> str:
        return self._sig


class _FakeWorkspace:
    def __init__(
        self,
        programs: dict[str, list[tuple[str, str, str]]] | None = None,
        *,
        xref_paths: dict[str, Path] | None = None,
        index_paths: dict[str, Path] | None = None,
    ) -> None:
        self._programs = programs or {}
        self._xref_paths = xref_paths or {}
        self._index_paths = index_paths or {}

    def list_open(
        self, parent_file_id: str | None = None, *, include_restorable: bool = False
    ) -> list[dict[str, Any]]:
        _ = (parent_file_id, include_restorable)
        return [{"program_id": pid, "name": f"{pid}.bin"} for pid in self._programs]

    def get(self, program_id: str) -> Any:
        rows = self._programs.get(program_id, [])

        class _FM:
            def getFunctions(self, _forward: bool) -> list[_FakeFn]:
                return [_FakeFn(ep, name, sig) for ep, name, sig in rows]

        class _Prog:
            def getFunctionManager(self) -> _FM:
                return _FM()

        class _Api:
            def getCurrentProgram(self) -> _Prog:
                return _Prog()

        return _Api()

    def search_index_path(self, program_id: str) -> Path | None:
        return self._index_paths.get(program_id)

    def xref_cache_path(self, program_id: str) -> Path | None:
        return self._xref_paths.get(program_id)


def _make_plugin(resolver=None) -> tuple[TriagePlugin, _StubDecisionClient]:
    def _default_resolver(_inp: str, qs: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, q in qs.items():
            qtype = q.get("type")
            if qtype == "score":
                out[k] = {"type": "score", "score": 3.2, "confidence": 0.91}
            elif qtype == "choice":
                first = next(iter(q.get("criteria", {"other": ""})), "other")
                out[k] = {"type": "choice", "choice": first, "confidence": 0.92}
            else:
                out[k] = {"type": "noul", "noul": 0.85, "confidence": 0.90}
        return out

    client = _StubDecisionClient(resolver or _default_resolver)
    cfg = TriagePluginConfig(enabled=True, api_key="test-key", auto_security_scan=True)
    return TriagePlugin(cfg, client=client), client  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 1. Exact 9 / 10 tool surface & tools/list description budget reduction
# ---------------------------------------------------------------------------


def test_facade_exposes_exact_9_default_or_10_with_triage_and_shrinks_schema(transfer) -> None:
    disabled_plugin = TriagePlugin(TriagePluginConfig(enabled=False))
    reg_9 = build_default_registry(
        _FakeWorkspace(),  # type: ignore[arg-type]
        object(),
        lambda _jid: None,
        transfer,
        triage_plugin=disabled_plugin,
    )
    app_9 = create_mcp_app(reg_9, host="127.0.0.1", port=8765, transfer=transfer)
    tools_9 = asyncio.run(app_9.list_tools())
    assert len(tools_9) == MAX_DEFAULT_TOOLS == 9
    assert [t.name for t in tools_9] == [
        "files",
        "program",
        "search",
        "xrefs",
        "decompile",
        "inspect",
        "edit",
        "security_scan",
        "ghidra_exec",
    ]

    enabled_plugin, _ = _make_plugin()
    reg_10 = build_default_registry(
        _FakeWorkspace(),  # type: ignore[arg-type]
        object(),
        lambda _jid: None,
        transfer,
        triage_plugin=enabled_plugin,
    )
    app_10 = create_mcp_app(
        reg_10, host="127.0.0.1", port=8765, transfer=transfer, triage_enabled=True
    )
    tools_10 = asyncio.run(app_10.list_tools())
    assert len(tools_10) == 10
    assert [t.name for t in tools_10][-1] == "triage"

    # Compare total description payload of public 9-tool facade vs legacy 66 internal tools.
    legacy_desc_chars = sum(len(t.description) for t in reg_9.internal_registry.all_tools())
    facade_desc_chars = sum(len(t.description or "") for t in tools_9)
    assert len(reg_9.internal_registry.all_tools()) == 85
    assert facade_desc_chars < legacy_desc_chars * 0.5


# ---------------------------------------------------------------------------
# 2. action="help" / kind="help" across all multiplexed facade tools + triage
# ---------------------------------------------------------------------------


def _call(fn: Any, *args: Any, **kwargs: Any) -> Any:
    res = fn(*args, **kwargs)
    if inspect.isawaitable(res):
        return asyncio.run(res)
    return res


def test_help_introspection_on_all_facade_tools_and_triage(transfer) -> None:
    plugin, _ = _make_plugin()
    reg = build_default_registry(
        _FakeWorkspace(),  # type: ignore[arg-type]
        object(),
        lambda _jid: None,
        transfer,
        triage_plugin=plugin,
    )
    handlers = {t.name: t.handler for t in reg.enabled_tools()}

    files_help = _call(handlers["files"], action="help")
    assert files_help["tool"] == "files"
    assert {"upload_create", "list", "ipa_inspect", "apk_inspect"} <= set(files_help["supported"])

    program_help = _call(handlers["program"], action="help")
    assert program_help["tool"] == "program"
    assert {"open", "list", "info", "close", "analysis_start"} <= set(program_help["supported"])

    search_help = _call(handlers["search"], program_id="p1", kind="help")
    assert search_help["tool"] == "search"
    assert {"functions", "strings", "symbols", "objc_classes", "jni_natives"} <= set(
        search_help["supported"]
    )

    xrefs_help = _call(handlers["xrefs"], program_id="p1", kind="help")
    assert xrefs_help["tool"] == "xrefs"
    assert {"references", "objc_xrefs", "call_graph", "cfg", "imports_resolve"} <= set(
        xrefs_help["supported"]
    )

    inspect_help = _call(handlers["inspect"], program_id="p1", kind="help")
    assert inspect_help["tool"] == "inspect"
    assert {"function", "instructions", "pcode", "memory", "macho", "elf"} <= set(
        inspect_help["supported"]
    )

    edit_help = _call(handlers["edit"], program_id="p1", action="help")
    assert edit_help["tool"] == "edit"
    assert {"function_rename", "comment_set", "memory_patch", "data_type_define"} <= set(
        edit_help["supported"]
    )

    triage_help = _call(handlers["triage"], action="help")
    assert triage_help["tool"] == "triage"
    assert set(triage_help["actions"]) == {"evaluate", "filter", "classify", "help"}
    assert set(triage_help["presets"]) == set(PRESET_REGISTRY)

    # status / presets aliases resolve cleanly to help payload
    assert _call(handlers["triage"], action="status")["tool"] == "triage"
    assert _call(handlers["triage"], action="presets")["presets"] == triage_help["presets"]

    # Pruned low-value actions are rejected cleanly
    for removed_action in ("rank_functions", "filter_findings", "behavior_matrix", "patch_diff"):
        with pytest.raises(Exception, match="未知 triage action"):
            _call(handlers["triage"], action=removed_action, program_id="p1")


# ---------------------------------------------------------------------------
# 3. End-to-end ghidra_exec Code Mode (ghidra.*, triage.*, parallel, help)
# ---------------------------------------------------------------------------


def test_ghidra_exec_end_to_end_ghidra_triage_parallel_and_help(transfer) -> None:
    ws = _FakeWorkspace({"p1": [("0x1000", "aes_encrypt", "void()")]})
    plugin, _ = _make_plugin()
    reg = build_default_registry(
        ws,  # type: ignore[arg-type]
        object(),
        lambda _jid: None,
        transfer,
        triage_plugin=plugin,
    )
    ghidra_exec = {t.name: t.handler for t in reg.enabled_tools()}["ghidra_exec"]

    # help() lists both ghidra.* and triage.* APIs
    help_res = _call(ghidra_exec, code="result = help('program_list')")
    assert help_res["ok"] is True
    assert "program_list" in str(help_res["result"])

    # End-to-end script exercising ghidra.*, triage.*, and parallel(...)
    script = """
progs = ghidra.program_list()
presets = triage.presets()
ev = triage.evaluate(
    items=[{"name": "aes_encrypt"}],
    question="Is this crypto?",
    mode="noul",
)
squared = parallel(lambda x: x * x, [1, 2, 3, 4], max_workers=2)
result = {
    "programs": progs,
    "preset_count": len(presets),
    "eval_count": ev["evaluated"],
    "squared": squared,
}
"""
    exec_res = _call(ghidra_exec, code=script, timeout_seconds=15.0)
    assert exec_res["ok"] is True, exec_res
    payload = exec_res["result"]
    assert payload["programs"] == [{"program_id": "p1", "name": "p1.bin"}]
    assert payload["preset_count"] == len(PRESET_REGISTRY)
    assert payload["eval_count"] == 1
    assert payload["squared"] == [1, 4, 9, 16]


# ---------------------------------------------------------------------------
# 4. post_unlock_enricher lock release ordering + PostUnlockCircuitBreaker
# ---------------------------------------------------------------------------


def test_post_unlock_enricher_runs_after_program_lock_released() -> None:
    import threading

    locks = ProgramLocks()
    observed: dict[str, bool] = {}

    def _can_acquire_write_immediately(pid: str) -> bool:
        acquired = threading.Event()
        done = threading.Event()

        def _probe() -> None:
            with locks.hold(pid):
                acquired.set()
            done.set()

        t = threading.Thread(target=_probe, daemon=True)
        t.start()
        ok = acquired.wait(timeout=0.08)
        if ok:
            done.wait(timeout=0.5)
        return ok

    def _core_read(program_id: str) -> dict[str, Any]:
        # While core handler runs under read lock, a writer thread cannot acquire write lock.
        observed["write_blocked_in_core"] = not _can_acquire_write_immediately(program_id)
        return {"program_id": program_id, "value": 42}

    def _enricher(raw: dict[str, Any]) -> dict[str, Any]:
        # By the time post_unlock_enricher runs, the ProgramLocks read lock MUST be released,
        # so acquiring hold immediately succeeds without deadlocking.
        with locks.hold(raw["program_id"]):
            observed["write_lock_acquired_in_enricher"] = True
        return {**raw, "enriched": True}

    desc = "读取测试。\n\n输入输出与副作用：只读。\n\n何时使用：测试锁顺序。"
    internal = ToolRegistry(max_default_tools=None)
    internal.register(
        ToolDefinition(
            name="read_probe",
            description=desc,
            handler=_core_read,
            scope="program",
        )
    )
    runner = InternalToolRunner(internal, program_locks=locks)
    try:
        out = runner.run_sync(
            "read_probe",
            {"program_id": "p-lock"},
            post_unlock_enricher=_enricher,
        )
    finally:
        runner.circuit_breaker.shutdown()

    assert observed == {
        "write_blocked_in_core": True,
        "write_lock_acquired_in_enricher": True,
    }
    assert out == {"program_id": "p-lock", "value": 42, "enriched": True}


def test_post_unlock_circuit_breaker_timeout_open_and_fail_open() -> None:
    breaker = PostUnlockCircuitBreaker(
        timeout_seconds=0.05,
        failure_threshold=2,
        recovery_seconds=0.15,
    )
    raw = {"findings": ["a"]}
    invoked = 0

    def _slow_enricher(data: Any) -> Any:
        nonlocal invoked
        invoked += 1
        time.sleep(0.25)
        return {**data, "triage": "late"}

    try:
        assert breaker.state == "closed"
        # First timeout -> fail-open returns raw
        assert breaker.run_sync(_slow_enricher, raw) == raw
        assert breaker.state == "closed"
        # Second consecutive timeout -> trips circuit to open
        assert breaker.run_sync(_slow_enricher, raw) == raw
        assert breaker.state == "open"

        # While open, enricher is skipped immediately (fail-open)
        calls_before = invoked
        assert breaker.run_sync(lambda d: {**d, "triage": "should_skip"}, raw) == raw
        assert invoked == calls_before

        # After recovery window, half-open probe succeeds and closes the circuit
        time.sleep(0.18)
        assert breaker.state == "half_open"
        recovered = breaker.run_sync(lambda d: {**d, "triage": "ok"}, raw)
        assert recovered == {"findings": ["a"], "triage": "ok"}
        assert breaker.state == "closed"
    finally:
        breaker.shutdown()


# ---------------------------------------------------------------------------
# 5. All 6 triage_presets + strip_decompile_boilerplate
# ---------------------------------------------------------------------------


def test_strip_decompile_boilerplate_removes_arc_canary_and_decl_wall() -> None:
    noisy_c = """
void FUN_1000(id param_1) {
    undefined8 uVar1;
    undefined8 uVar2;
    undefined8 uVar3;
    undefined8 uVar4;
    long local_10;
    local_10 = *(long *)PTR____stack_chk_guard;
    /* WARNING: Could not recover jumptable */
    objc_retain(param_1);
    swift_retain(param_1);
    aes_cbc_encrypt(param_1, 0x10);
    objc_release(param_1);
    if (local_10 != *(long *)PTR____stack_chk_guard) {
        __stack_chk_fail();
    }
    return;
}
"""
    cleaned = strip_decompile_boilerplate(noisy_c, max_chars=500)
    assert "aes_cbc_encrypt(param_1, 0x10);" in cleaned
    assert "objc_retain" not in cleaned
    assert "swift_retain" not in cleaned
    assert "objc_release" not in cleaned
    assert "__stack_chk_fail" not in cleaned
    assert "PTR____stack_chk_guard" not in cleaned
    assert "uVar1" not in cleaned
    assert "WARNING:" not in cleaned


@pytest.mark.parametrize(
    ("preset_name", "expected_heads"),
    [
        ("module_clustering", 3),
        ("algo_protocol_id", 4),
        ("fun_semantic_naming", 3),
        ("struct_field_roles", 2),
        ("callchain_denoise", 2),
        ("patch_diff_triage", 3),
    ],
)
def test_all_six_triage_presets_build_and_postprocess(
    preset_name: str, expected_heads: int
) -> None:
    assert len(list_presets()) == len(PRESET_REGISTRY)
    items = [{"name": "item_a", "address": "0x1000"}, {"name": "item_b", "address": "0x2000"}]
    questions, postprocess = build_preset(preset_name, items, focus="crypto audit")
    assert len(questions) == len(items) * expected_heads

    # Synthesize valid answers for every question type
    answers: dict[str, Any] = {}
    for qid, q in questions.items():
        if q["type"] == "choice":
            first_choice = next(iter(q["criteria"]))
            answers[qid] = {"type": "choice", "choice": first_choice, "confidence": 0.9}
        elif q["type"] == "score":
            answers[qid] = {"type": "score", "score": 3.5, "confidence": 0.88}
        else:
            answers[qid] = {"type": "noul", "noul": 0.85, "confidence": 0.9}

    rows = postprocess(answers)
    assert len(rows) == 2
    if preset_name == "fun_semantic_naming":
        # High confidence >= 0.75 and certainty >= 0.70 produces synthesized verb_noun name
        assert rows[0]["suggested_name"] is not None and "_" in rows[0]["suggested_name"]


# ---------------------------------------------------------------------------
# 6. ProgramSemanticCache
# ---------------------------------------------------------------------------


def test_program_semantic_cache_lru_merge_and_clear() -> None:
    cache = ProgramSemanticCache(max_programs=2, max_entries_per_program=16)
    cache.put("p1", "0x1000", {"domain": "crypto", "confidence": 0.8})
    # Lower confidence does not overwrite existing field
    cache.put("p1", "0x1000", {"domain": "ui", "confidence": 0.4})
    assert cache.get("p1", "0x1000")["domain"] == "crypto"  # type: ignore[index]
    # Higher confidence updates field
    cache.put("p1", "0x1000", {"domain": "auth", "role": "core_domain", "confidence": 0.95})
    entry = cache.get("p1", "0x1000")
    assert entry is not None
    assert entry["domain"] == "auth" and entry["role"] == "core_domain"
    assert cache.stats("p1") == {"cached_labels": 1}

    # LRU eviction across programs (max_programs=2)
    cache.put("p2", "0x2000", {"domain": "net", "confidence": 0.7})
    cache.put("p3", "0x3000", {"domain": "io", "confidence": 0.7})
    assert cache.get("p1", "0x1000") is None
    cache.clear_program("p2")
    assert cache.get("p2", "0x2000") is None


# ---------------------------------------------------------------------------
# 7. CSR micro-fingerprint builder (GMCPXRF1 + SQLite search index)
# ---------------------------------------------------------------------------


def test_build_csr_micro_fingerprints_extracts_callers_callees_strings_and_imports(
    tmp_path: Path,
) -> None:
    xref_file = tmp_path / "prog.xref.bin"
    # Function at 0x1000 (size 0x40):
    # - called from 0x0800
    # - calls 0x2000 (CCCrypt import symbol)
    # - references string at 0x3000 ("AES-256-GCM")
    write_xref_cache(
        xref_file,
        [
            (0x0800, 0x1000, KIND_CALL),
            (0x1010, 0x2000, KIND_CALL),
            (0x1018, 0x3000, KIND_DATA),
        ],
    )

    fn_tsv = tmp_path / "functions.tsv"
    sym_tsv = tmp_path / "symbols.tsv"
    str_tsv = tmp_path / "strings.tsv"
    fn_tsv.write_text("00001000\tFUN_00001000\t0\t0\n", encoding="utf-8")
    sym_tsv.write_text("CCCrypt\t00002000\tFunction\tIMPORTED\t1\n", encoding="utf-8")
    str_tsv.write_text("00003000\t11\tstring\tAES-256-GCM\n", encoding="utf-8")
    db_path = tmp_path / "search.sqlite3"
    build_sqlite_from_tsvs(
        db_path,
        functions_tsv=fn_tsv,
        symbols_tsv=sym_tsv,
        strings_tsv=str_tsv,
    )

    ws = _FakeWorkspace(
        {"p1": [("0x1000", "FUN_00001000", "void()")]},
        xref_paths={"p1": xref_file},
        index_paths={"p1": db_path},
    )
    fps = build_csr_micro_fingerprints(
        ws,
        "p1",
        [{"entry_point": "0x1000", "name": "FUN_00001000", "size": 0x40}],
    )
    assert len(fps) == 1
    fp = fps[0]
    assert fp["callers"] == 1
    assert fp["callees"] == 1
    assert "AES-256-GCM" in fp["strings"]
    assert "CCCrypt" in fp["imports"]


# ---------------------------------------------------------------------------
# 8. 2-stage low-confidence parallel decompile funnel in rank_functions
# ---------------------------------------------------------------------------


def test_rank_functions_two_stage_low_confidence_decompile_funnel() -> None:
    stage = {"n": 0}

    def _resolver(_inp: str, qs: dict[str, Any]) -> dict[str, Any]:
        stage["n"] += 1
        if stage["n"] == 1:
            # Stage 1 returns low confidence (< 0.72) to trigger Stage 2 parallel decompile
            return {k: {"type": "score", "score": 2.0, "confidence": 0.40} for k in qs}
        return {k: {"type": "score", "score": 3.8, "confidence": 0.94} for k in qs}

    plugin, client = _make_plugin(_resolver)
    ws = _FakeWorkspace(
        {"p1": [("0x1000", "FUN_1000", "void()"), ("0x1100", "FUN_1100", "void()")]}
    )
    decompiled: list[str] = []

    def _fake_decompile(*, program_id: str, address: str, **_kw: Any) -> dict[str, Any]:
        decompiled.append(f"{program_id}:{address}")
        return {"c": f"void {address}(void) {{ AES_encrypt(); }}"}

    res = plugin.rank_functions(
        workspace=ws,
        program_locks=None,
        program_id="p1",
        goal="locate AES encryption routine",
        decompile_fn=_fake_decompile,
    )
    assert res["stage2_refined_count"] == 2
    assert len(decompiled) == 2
    assert len(client.calls) == 2
    assert res["ranked"][0]["stage2_refined"] is True
    assert res["ranked"][0]["confidence"] == 0.94


# ---------------------------------------------------------------------------
# 9. enrich_decompile_outline (>16K code), enrich_package_members, enrich_call_graph
# ---------------------------------------------------------------------------


def test_enrich_decompile_outline_on_large_code() -> None:
    plugin, _ = _make_plugin()
    blocks = []
    for i in range(12):
        body = f"  x += {i}; // " + ("A" * 1500)
        blocks.append(f"if (state == {i}) {{\n{body}\n}}")
    huge_code = "void giant_dispatch(int state) {\n" + "\n".join(blocks) + "\n}\n"
    assert len(huge_code) >= 16_000

    raw = {"name": "giant_dispatch", "address": "0x4000", "c": huge_code, "truncated": False}
    enriched = enrich_decompile_outline(plugin, "p1", raw)
    assert enriched["c"] == huge_code
    assert "triage_outline" in enriched
    assert enriched["triage_outline"]["total_blocks"] >= 2
    assert 1 <= len(enriched["triage_outline"]["top_blocks"]) <= 5


def test_triage_filter_and_classify_facade_and_sandbox(transfer) -> None:
    def _resolver(_inp: str, qs: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, q in qs.items():
            if q.get("type") == "choice":
                out[k] = {"type": "choice", "choice": "crypto", "confidence": 0.94}
            else:
                prob = 0.92 if k.endswith("_0") else 0.15
                out[k] = {"type": "noul", "noul": prob, "confidence": 0.90}
        return out

    plugin, _ = _make_plugin(_resolver)
    ws = _FakeWorkspace({"p1": [("0x1000", "aes_encrypt", "void()"), ("0x2000", "log_msg", "void()")]})
    reg = build_default_registry(
        ws,  # type: ignore[arg-type]
        object(),
        lambda _jid: None,
        transfer,
        triage_plugin=plugin,
    )
    handlers = {t.name: t.handler for t in reg.enabled_tools()}

    filtered = _call(
        handlers["triage"],
        action="filter",
        goal="performs AES encryption",
        items=[{"name": "aes_encrypt"}, {"name": "log_msg"}],
        args={"min_prob": 0.5},
    )
    assert filtered["total_evaluated"] == 2
    assert filtered["matched_count"] == 1
    assert filtered["matched"][0]["item"]["name"] == "aes_encrypt"

    classified = _call(
        handlers["triage"],
        action="classify",
        items=[{"name": "aes_encrypt"}],
        args={"choices": {"crypto": "cryptographic routine", "ui": "UI glue"}},
    )
    assert classified["evaluated"] == 1
    assert classified["results"][0]["choice"] == "crypto"

    # Also verify triage.filter and triage.classify work directly inside ghidra_exec
    script = """
f = triage.filter("AES encryption", items=[{"name": "aes_encrypt"}, {"name": "log_msg"}], min_prob=0.5)
c = triage.classify({"crypto": "crypto", "ui": "ui"}, items=[{"name": "aes_encrypt"}])
result = {"matched": f["matched_count"], "choice": c["results"][0]["choice"]}
"""
    exec_res = _call(handlers["ghidra_exec"], code=script, timeout_seconds=15.0)
    assert exec_res["ok"] is True, exec_res
    assert exec_res["result"] == {"matched": 1, "choice": "crypto"}


def test_enrich_decompile_outline_skips_small_functions_even_with_focus() -> None:
    plugin, client = _make_plugin()
    small_raw = {
        "name": "small_helper",
        "address": "0x2000",
        "c": "int small_helper(int x) { switch (x) { case 1: return 2; default: return 0; } }",
        "truncated": False,
    }
    out = enrich_decompile_outline(plugin, "p1", small_raw, focus="find crypto")
    assert "triage_outline" not in out
    assert client.calls == []


# ---------------------------------------------------------------------------
# 10. patch_diff_triage
# ---------------------------------------------------------------------------


def test_patch_diff_triage_detects_added_modified_removed_functions() -> None:
    plugin, _ = _make_plugin()
    ws = _FakeWorkspace(
        {
            "old": [
                ("0x0800", "unchanged_fn", "void()"),
                ("0x1000", "verify_sig", "int(char*)"),
                ("0x2000", "legacy_check", "void()"),
            ],
            "new": [
                ("0x0800", "unchanged_fn", "void()"),
                ("0x1000", "verify_sig", "int(char*, size_t)"),
                ("0x4000", "anti_frida_guard", "int()"),
            ],
        }
    )
    res = plugin.patch_diff_triage(
        old_program_id="old",
        new_program_id="new",
        workspace=ws,
        focus="security fixes",
    )
    assert res["summary"]["added_count"] == 1
    assert res["summary"]["modified_count"] == 1
    assert res["summary"]["removed_count"] == 1
    assert len(res["all_changes"]) == 3


# ---------------------------------------------------------------------------
# 11. All 5 MCP lifecycle prompts
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("triage_enabled", [False, True])
def test_five_mcp_prompts_registered_and_renderable(transfer, triage_enabled: bool) -> None:
    plugin = (
        _make_plugin()[0]
        if triage_enabled
        else TriagePlugin(TriagePluginConfig(enabled=False))
    )
    reg = build_default_registry(
        _FakeWorkspace(),  # type: ignore[arg-type]
        object(),
        lambda _jid: None,
        transfer,
        triage_plugin=plugin,
    )
    app = create_mcp_app(
        reg, host="127.0.0.1", port=8765, transfer=transfer, triage_enabled=triage_enabled
    )
    prompts = asyncio.run(app.list_prompts())
    prompt_names = {p.name for p in prompts}
    assert prompt_names == {
        "quick_triage",
        "architecture_radar",
        "protocol_crypto_hunt",
        "patch_diff_audit",
        "hypothesis_court",
        "deobfuscate_and_analyze",
        "code_mode_cookbook",
    }

    samples = [
        ("quick_triage", {"program_id": "p1"}),
        ("architecture_radar", {"program_id": "p1"}),
        ("protocol_crypto_hunt", {"program_id": "p1", "clue": "X-Sign"}),
        ("patch_diff_audit", {"old_program_id": "p1", "new_program_id": "p2"}),
        ("hypothesis_court", {"program_id": "p1", "mechanism_question": "Uses AES-GCM?"}),
    ]
    for name, args in samples:
        rendered = asyncio.run(app.get_prompt(name, args))
        text = "\n".join(getattr(m.content, "text", "") for m in rendered.messages)
        assert "p1" in text
        if triage_enabled:
            assert "triage(" in text or "triage." in text
        else:
            assert "ghidra_exec" in text


def test_analysis_jobs_busy_stage_rate_eta_list_and_force_interrupt(tmp_path) -> None:
    from ghidra_mcp.analysis_jobs import AnalysisJobJournal, AnalysisJobManager, ProgramBusyError
    from ghidra_mcp.tools.operations import register_operation_tools
    from ghidra_mcp.registry import ToolRegistry

    class _FakeMonitor:
        def __init__(self) -> None:
            self.cancelled = False

        def cancel(self) -> None:
            self.cancelled = True

        def getMessage(self) -> str:
            return "Disassembled 1 K"

        def getProgress(self) -> int:
            return 500

        def getMaximum(self) -> int:
            return 1000

    class _FakeThread:
        def __init__(self) -> None:
            self.interrupted = False

        def interrupt(self) -> None:
            self.interrupted = True

    class _FakeWorkspace:
        def contains(self, program_id: str) -> bool:
            return program_id == "p1"

    journal = AnalysisJobJournal(tmp_path / "jobs.db")
    mgr = AnalysisJobManager(journal, _FakeWorkspace())  # type: ignore[arg-type]
    job = mgr.create("p1")
    job_id = str(job["analysis_job_id"])
    journal.try_transition(job_id, {"queued"}, "running")
    mon = _FakeMonitor()
    worker_thread = _FakeThread()
    mgr.publish_monitor(job_id, mon)
    mgr._worker_threads[job_id] = worker_thread

    # 1. ProgramBusyError includes stage & elapsed
    with pytest.raises(ProgramBusyError) as exc_info:
        mgr.ensure_idle("p1")
    assert job_id in str(exc_info.value)
    assert "Disassembled 1 K" in str(exc_info.value)

    # 2. status() includes rate_per_sec & eta_seconds keys
    st = mgr.status(job_id)
    assert st["progress"]["message"] == "Disassembled 1 K"
    assert "rate_per_sec" in st["progress"]
    assert "eta_seconds" in st["progress"]

    # 3. analysis_status without analysis_job_id returns active_job + jobs
    reg = ToolRegistry(max_default_tools=None)
    register_operation_tools(reg, _FakeWorkspace(), mgr, lambda _id: None)  # type: ignore[arg-type]
    listed = reg.get("analysis_status").handler(program_id="p1")
    assert listed["active_job"]["analysis_job_id"] == job_id
    assert len(listed["jobs"]) == 1

    # 4. cancel(force=True) interrupts worker thread
    res = reg.get("analysis_cancel").handler(analysis_job_id=job_id, force=True)
    assert res["status"] == "cancelling"
    assert mon.cancelled is True
    assert worker_thread.interrupted is True


def test_program_transaction_undo_matches_ghidra_prefixed_name() -> None:
    from ghidra_mcp.transaction import program_transaction

    class _FakeProgram:
        def __init__(self) -> None:
            self.undone = False

        def startTransaction(self, desc: str) -> int:
            return 1

        def endTransaction(self, tx: int, commit: bool) -> None:
            pass

        def canUndo(self) -> bool:
            return True

        def getUndoName(self) -> str:
            return "discover: Create function"

        def undo(self) -> None:
            self.undone = True

    prog = _FakeProgram()
    with pytest.raises(OSError, match="disk full"):
        with program_transaction(
            prog,
            "Create function",
            persist=lambda: (_ for _ in ()).throw(OSError("disk full")),
        ):
            pass
    assert prog.undone is True


def test_facade_xrefs_and_inspect_target_mapping_and_args_fallback() -> None:
    from ghidra_mcp.facade import build_facade_registry

    desc = "测试桩。\n\n输入输出与副作用：只读。\n\n何时使用：单元测试。"
    internal = ToolRegistry(max_default_tools=None)

    def _echo(**kwargs: Any) -> dict[str, Any]:
        return dict(kwargs)

    for name in (
        "objc_xrefs",
        "references_list",
        "instructions_list",
        "pcode_list",
        "memory_read",
        "data_get",
        "function_get",
        "variables_list",
    ):
        internal.register(
            ToolDefinition(name=name, description=desc, handler=_echo, scope="workspace")
        )

    runner = InternalToolRunner(internal)
    try:
        public = build_facade_registry(internal, runner)
        xrefs_fn = public.get("xrefs").handler
        inspect_fn = public.get("inspect").handler

        # xrefs(kind="objc_xrefs"): both flat target and nested args={"selector": ...} work
        assert _call(xrefs_fn, program_id="p1", kind="objc_xrefs", target="foo:")["selector"] == "foo:"
        assert (
            _call(xrefs_fn, program_id="p1", kind="objc_xrefs", target=None, args={"selector": "foo:"})[
                "selector"
            ]
            == "foo:"
        )
        assert (
            _call(xrefs_fn, program_id="p1", kind="objc_xrefs", target="foo:", args={"selector": None})[
                "selector"
            ]
            == "foo:"
        )

        # inspect(kind=...): both flat target and nested args={"address": ...} work
        for kind in ("instructions", "pcode", "memory", "data", "function", "variables"):
            flat = _call(inspect_fn, program_id="p1", kind=kind, target="0x1000")
            nested = _call(inspect_fn, program_id="p1", kind=kind, target=None, args={"address": "0x1000"})
            assert flat["address"] == "0x1000"
            assert nested["address"] == "0x1000"
    finally:
        runner.circuit_breaker.shutdown()


def test_ghidra_exec_max_steps_validation_and_enforcement(transfer) -> None:
    from ghidra_mcp.code_sandbox import SandboxError
    from ghidra_mcp.tools.navigation import ToolInputError

    ws = _FakeWorkspace({"p1": [("0x1000", "main", "void()")]})
    reg = build_default_registry(
        ws,  # type: ignore[arg-type]
        object(),
        lambda _jid: None,
        transfer,
        triage_plugin=TriagePlugin(TriagePluginConfig(enabled=False)),
    )
    ghidra_exec = {t.name: t.handler for t in reg.enabled_tools()}["ghidra_exec"]

    # Out-of-range or boolean max_steps raises ToolInputError
    for bad in (0, 999, 500_001, True):
        with pytest.raises(ToolInputError):
            _call(ghidra_exec, code="result = 1", max_steps=bad)

    # Small max_steps=1_000 stops a 2_000-iteration loop, while max_steps=100_000 completes it
    loop_code = "total = 0\nfor i in range(2000):\n    total += i\nresult = total"
    with pytest.raises(SandboxError, match="max_steps"):
        _call(ghidra_exec, code=loop_code, max_steps=1_000)

    large = _call(ghidra_exec, code=loop_code, max_steps=100_000)
    assert large["ok"] is True
    assert large["result"] == sum(range(2000))


def test_post_unlock_circuit_breaker_default_timeout_is_4_5s() -> None:
    breaker = PostUnlockCircuitBreaker()
    try:
        assert breaker.timeout_seconds == 4.5
    finally:
        breaker.shutdown()


def test_evaluate_batch_auto_chunks_large_items_and_caches_semantics() -> None:
    from ghidra_mcp.triage_plugin import DecisionResult, TriagePlugin, TriagePluginConfig

    calls: list[int] = []

    class _FakeClient:
        def evaluate(self, shared_input: str, questions: dict[str, dict[str, object]]) -> DecisionResult:
            calls.append(len(questions))
            answers = {k: {"noul": 0.9, "confidence": 0.88} for k in questions}
            return DecisionResult(
                answers=answers,
                input_tokens=100,
                output_tokens=0,
                requests_made=1,
            )

    plugin = TriagePlugin(TriagePluginConfig(api_key="test-key", enabled=True))
    plugin._client = _FakeClient()  # type: ignore[assignment]
    items = [{"entry_point": f"0x{0x1000 + i:x}", "key": f"k_{i}"} for i in range(620)]
    out = plugin.evaluate_batch(
        items=items,
        question="Is this security-sensitive?",
        mode="noul",
        program_id="p_batch",
        top_k=620,
    )
    assert out["evaluated"] == 620
    assert out["chunks_executed"] == 2
    assert len(calls) == 2
    assert sum(calls) == 620
    assert len(out["results"]) == 620
    cached = plugin.semantic_cache.get("p_batch", "0x1000")
    assert cached is not None and cached["confidence"] == 0.88


def test_enrichers_skip_short_decompile_while_returning_cached_semantics() -> None:
    from ghidra_mcp.triage_enrichers import enrich_decompile_outline
    from ghidra_mcp.triage_plugin import TriagePlugin, TriagePluginConfig

    api_calls = 0

    class _NeverCallPlugin(TriagePlugin):
        def evaluate_fast(self, *args, **kwargs):  # type: ignore[override]
            nonlocal api_calls
            api_calls += 1
            return None

    plugin = _NeverCallPlugin(TriagePluginConfig(api_key="test-key", enabled=True))
    plugin.semantic_cache.put("p1", "0x1000", {"role": "crypto_signing", "confidence": 0.92})

    # Short function (<16000 chars, not truncated) with focus should skip API call but attach cached_semantics
    short_res = enrich_decompile_outline(
        plugin,
        "p1",
        {"entry_point": "0x1000", "c": "int foo(int a) {\n  return a + 1;\n}\n", "truncated": False},
        focus="find signing",
    )
    assert api_calls == 0
    assert short_res["cached_semantics"]["role"] == "crypto_signing"
    assert "triage_outline" not in short_res


def test_facade_xrefs_and_inspect_common_aliases() -> None:
    from ghidra_mcp.facade import build_facade_registry
    from ghidra_mcp.registry import ToolDefinition, ToolRegistry
    from ghidra_mcp.server import InternalToolRunner

    calls: list[tuple[str, dict[str, object]]] = []
    internal = ToolRegistry(max_default_tools=None)

    def _ref(program_id: str, address: str, direction: str = "both", limit: int = 50) -> dict[str, object]:
        calls.append(("references_list", {"address": address, "direction": direction, "limit": limit}))
        return {"references": []}

    def _sym(program_id: str, contains: str | None = None) -> dict[str, object]:
        calls.append(("symbols_list", {"contains": contains}))
        return {"symbols": []}

    for name, fn in (("references_list", _ref), ("symbols_list", _sym)):
        internal.register(
            ToolDefinition(
                name=name,
                description="test\n\n输入输出与副作用：无\n\n何时使用：测试",
                handler=fn,
            )
        )

    runner = InternalToolRunner(internal)
    facade = build_facade_registry(internal, runner)
    _call(facade.get("xrefs").handler, program_id="p1", kind="refs_to", target="0x1000")
    _call(facade.get("xrefs").handler, program_id="p1", kind="to", target="0x2000")
    _call(facade.get("inspect").handler, program_id="p1", kind="symbols", target="Auth")

    assert calls == [
        ("references_list", {"address": "0x1000", "direction": "to", "limit": 50}),
        ("references_list", {"address": "0x2000", "direction": "to", "limit": 50}),
        ("symbols_list", {"contains": "Auth"}),
    ]


def test_facade_async_control_lane_isolation_when_ghidra_pool_saturated(transfer) -> None:
    import threading
    from ghidra_mcp.facade import build_facade_registry
    from ghidra_mcp.server import ControlToolExecutor, GhidraToolExecutor

    desc = "测试。\n\n输入输出与副作用：只读。\n\n何时使用：并发隔离测试。"
    started = threading.Event()
    release = threading.Event()
    internal = ToolRegistry(max_default_tools=None)

    def _slow_decompile(program_id: str, address: str, max_chars: int = 24000) -> dict[str, Any]:
        started.set()
        release.wait(2.0)
        return {"program_id": program_id, "address": address, "max_chars": max_chars}

    def _status(program_id: str | None = None) -> dict[str, Any]:
        return {"status": "running", "program_id": program_id}

    internal.register(ToolDefinition("decompile_function", desc, _slow_decompile, scope="program"))
    internal.register(
        ToolDefinition(
            "analysis_status", desc, _status, execution_lane="control", scope="workspace"
        )
    )
    runner = InternalToolRunner(internal)
    public = build_facade_registry(internal, runner)
    public.internal_runner = runner  # type: ignore[attr-defined]

    executor = GhidraToolExecutor(max_workers=1)
    controls = ControlToolExecutor(max_workers=2)
    locks = ProgramLocks()
    app = create_mcp_app(
        public,
        host="127.0.0.1",
        port=8765,
        transfer=transfer,
        tool_executor=executor,
        control_executor=controls,
        program_locks=locks,
    )

    decompile_tool = app._tool_manager._tools["decompile"]
    program_tool = app._tool_manager._tools["program"]

    async def _exercise() -> None:
        slow_task = asyncio.create_task(
            decompile_tool.run({"program_id": "p1", "address": "0x1000"})
        )
        assert await asyncio.to_thread(started.wait, 2.0)
        # GhidraToolExecutor (max_workers=1) is completely saturated; control-lane
        # program(action="analysis_status") must still return immediately!
        t0 = time.monotonic()
        status_res = await asyncio.wait_for(
            program_tool.run({"action": "analysis_status", "program_id": "p1"}),
            timeout=0.5,
        )
        assert time.monotonic() - t0 < 0.5
        assert status_res == {"status": "running", "program_id": "p1"}
        release.set()
        dec_res = await asyncio.wait_for(slow_task, timeout=2.0)
        assert dec_res["address"] == "0x1000"

    try:
        asyncio.run(_exercise())
    finally:
        release.set()
        executor.shutdown()
        controls.shutdown()
        runner.circuit_breaker.shutdown()


def test_facade_security_scan_yara_resolves_file_store_and_executable_path(tmp_path: Path) -> None:
    from ghidra_mcp.facade import build_facade_registry

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"HEADER_YARA_MARKER_1234_TAIL")
    rule_file = tmp_path / "rules.yar"
    rule_file.write_text(
        'rule find_marker { strings: $a = "YARA_MARKER_1234" condition: $a }',
        encoding="utf-8",
    )

    class _FakeStore:
        def blob_path(self, file_id: str) -> Path:
            if file_id == "f_bin":
                return sample
            if file_id == "f_yar":
                return rule_file
            raise FileNotFoundError(file_id)

    class _FakeYaraWorkspace:
        def open_paths(self) -> set[str]:
            # Real ProgramWorkspace.open_paths() returns set[str], never a dict!
            return {str(sample)}

        def source_of(self, program_id: str) -> dict[str, Any] | None:
            if program_id == "p_uploaded":
                return {"file_id": "f_bin", "member": None}
            if program_id == "p_member":
                return {"file_id": "f_archive", "member": "app/sample.bin"}
            return None

        def get(self, program_id: str) -> Any:
            class _Prog:
                def getExecutablePath(self) -> str:
                    return str(sample)

            class _Api:
                def getCurrentProgram(self) -> _Prog:
                    return _Prog()

            return _Api()

    internal = ToolRegistry(max_default_tools=None)
    runner = InternalToolRunner(internal)
    try:
        public = build_facade_registry(
            internal,
            runner,
            workspace=_FakeYaraWorkspace(),
            file_store=_FakeStore(),
        )
        scan = public.get("security_scan").handler

        res_uploaded = _call(
            scan,
            program_id="p_uploaded",
            engine="yara",
            yara_file_id="f_yar",
        )
        assert res_uploaded["engine"] == "yara-x"
        assert res_uploaded["total_matches"] == 1
        assert res_uploaded["matched_rules"][0]["identifier"] == "find_marker"

        # Extracted archive member falls back to program.getExecutablePath().
        res_member = _call(
            scan,
            program_id="p_member",
            engine="yara",
            yara_rules='rule find_marker { strings: $a = "YARA_MARKER_1234" condition: $a }',
        )
        assert res_member["total_matches"] == 1
    finally:
        runner.circuit_breaker.shutdown()


def test_facade_xrefs_forwards_depth_when_supported() -> None:
    from ghidra_mcp.facade import build_facade_registry

    desc = "测试。\n\n输入输出与副作用：只读。\n\n何时使用：测试 depth 透传。"
    internal = ToolRegistry(max_default_tools=None)

    def _call_graph(
        program_id: str, address: str, depth: int = 1, limit: int = 50
    ) -> dict[str, Any]:
        return {"program_id": program_id, "address": address, "depth": depth, "limit": limit}

    def _references_list(program_id: str, address: str, limit: int = 50) -> dict[str, Any]:
        return {"program_id": program_id, "address": address, "limit": limit}

    internal.register(ToolDefinition("call_graph", desc, _call_graph, scope="program"))
    internal.register(ToolDefinition("references_list", desc, _references_list, scope="program"))

    runner = InternalToolRunner(internal)
    try:
        public = build_facade_registry(internal, runner)
        xrefs_fn = public.get("xrefs").handler

        cg = _call(xrefs_fn, program_id="p1", kind="call_graph", target="0x1000", depth=3)
        assert cg["depth"] == 3

        # Explicit args["depth"] still takes precedence.
        cg_override = _call(
            xrefs_fn, program_id="p1", kind="call_graph", target="0x1000", depth=3, args={"depth": 5}
        )
        assert cg_override["depth"] == 5

        # Tools without a depth parameter do not receive an unexpected depth kwarg.
        refs = _call(xrefs_fn, program_id="p1", kind="references", target="0x1000", depth=3)
        assert refs == {"program_id": "p1", "address": "0x1000", "limit": 50}
    finally:
        runner.circuit_breaker.shutdown()

