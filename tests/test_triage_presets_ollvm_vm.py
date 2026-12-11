"""Tests for Phase 3 OLLVM/VM triage presets (`obfuscation_kind`, `vm_handler_semantics`)."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from ghidra_mcp.triage_plugin import DecisionClient
from ghidra_mcp.triage_presets import (
    MAX_QUESTIONS_PER_REQUEST,
    PRESET_REGISTRY,
    build_obfuscation_kind_preset,
    build_preset,
    build_vm_handler_semantics_preset,
    get_preset_spec,
    list_presets,
)

_EXISTING_PRESETS: dict[str, int] = {
    "module_clustering": 3,
    "algo_protocol_id": 4,
    "fun_semantic_naming": 3,
    "struct_field_roles": 2,
    "callchain_denoise": 2,
    "patch_diff_triage": 3,
}


def test_registry_preserves_existing_presets_and_registers_new_ones() -> None:
    presets = list_presets()
    assert set(_EXISTING_PRESETS).issubset(presets)
    for name, heads_per_item in _EXISTING_PRESETS.items():
        assert presets[name]["heads_per_item"] == heads_per_item
        assert get_preset_spec(name) is not None

    assert "obfuscation_kind" in presets
    assert "vm_handler_semantics" in presets
    assert len(presets) == len(PRESET_REGISTRY) == 8

    obf_meta = presets["obfuscation_kind"]
    assert obf_meta["heads_per_item"] == 2
    assert obf_meta["max_items_per_request"] == MAX_QUESTIONS_PER_REQUEST // 2
    assert obf_meta["heads"] == ["obfuscation_kind", "deobf_priority_score"]

    vm_meta = presets["vm_handler_semantics"]
    assert vm_meta["heads_per_item"] == 2
    assert vm_meta["max_items_per_request"] == MAX_QUESTIONS_PER_REQUEST // 2
    assert vm_meta["heads"] == ["handler_kind", "is_non_trivial"]

    assert get_preset_spec("OBFUSCATION_KIND") is PRESET_REGISTRY["obfuscation_kind"]
    assert get_preset_spec("  vm_handler_semantics  ") is PRESET_REGISTRY["vm_handler_semantics"]
    assert build_obfuscation_kind_preset is PRESET_REGISTRY["obfuscation_kind"]["builder"]
    assert build_vm_handler_semantics_preset is PRESET_REGISTRY["vm_handler_semantics"]["builder"]


def test_obfuscation_kind_questions_and_postprocessing() -> None:
    items = [
        {"name": "FUN_0010a000", "address": "0x10a000", "cyclomatic": 42},
        {"name": "FUN_0010b000", "address": "0x10b000", "cyclomatic": 88},
        {"name": "FUN_0010c000", "address": "0x10c000", "cyclomatic": 19},
    ]
    questions, postprocess = build_preset(
        "obfuscation_kind",
        items,
        focus="ARM64 anti-tamper core",
        index_offset=10,
    )
    assert len(questions) == 6
    assert set(questions) == {
        "ob_10_kind",
        "ob_10_prio",
        "ob_11_kind",
        "ob_11_prio",
        "ob_12_kind",
        "ob_12_prio",
    }

    expected_choices = {"normal_switch", "ollvm_cff", "custom_vm", "packed_or_encrypted"}
    for idx in (10, 11, 12):
        q_kind = questions[f"ob_{idx}_kind"]
        assert q_kind["type"] == "choice"
        assert set(q_kind["criteria"]) == expected_choices
        assert "ARM64 anti-tamper core" in q_kind["instructions"]

        q_prio = questions[f"ob_{idx}_prio"]
        assert q_prio["type"] == "score"
        assert isinstance(q_prio["criteria"], list) and len(q_prio["criteria"]) == 5
        assert "ARM64 anti-tamper core" in q_prio["instructions"]

    answers = {
        "ob_10_kind": {"type": "choice", "choice": "normal_switch", "confidence": 0.92},
        "ob_10_prio": {"type": "score", "score": 0.2, "confidence": 0.90},
        "ob_11_kind": {"type": "choice", "choice": "custom_vm", "confidence": 0.96},
        "ob_11_prio": {"type": "score", "score": 3.8, "confidence": 0.94},
        "ob_12_kind": {"type": "choice", "choice": "ollvm_cff", "confidence": 0.85},
        "ob_12_prio": {"type": "score", "score": 2.5, "confidence": 0.83},
    }
    rows = postprocess(answers)
    assert [r["index"] for r in rows] == [11, 12, 10]
    assert rows[0]["obfuscation_kind"] == "custom_vm"
    assert rows[0]["deobf_priority_score"] == 4.8
    assert rows[0]["is_obfuscated"] is True
    assert rows[0]["deobf_priority_confidence"] == 0.94

    assert rows[1]["obfuscation_kind"] == "ollvm_cff"
    assert rows[1]["is_obfuscated"] is True

    assert rows[2]["obfuscation_kind"] == "normal_switch"
    assert rows[2]["is_obfuscated"] is False
    assert rows[2]["deobf_priority_score"] == 1.2


def test_vm_handler_semantics_questions_and_postprocessing() -> None:
    items = [
        {"name": "handler_00", "entry_point": "0x20100"},
        {"name": "handler_01", "entry_point": "0x20140"},
        {"name": "handler_02", "entry_point": "0x20180"},
    ]
    questions, postprocess = build_preset(
        "vm_handler_semantics",
        items,
        focus="bytecode signing VM",
        index_offset=5,
    )
    assert len(questions) == 6
    assert set(questions) == {
        "vh_5_sem",
        "vh_5_work",
        "vh_6_sem",
        "vh_6_work",
        "vh_7_sem",
        "vh_7_work",
    }

    expected_choices = {
        "arith_logic",
        "mem_access",
        "control_flow",
        "jni_or_ext_call",
        "crypto_or_hash",
        "dispatcher_glue",
    }
    for idx in (5, 6, 7):
        q_sem = questions[f"vh_{idx}_sem"]
        assert q_sem["type"] == "choice"
        assert set(q_sem["criteria"]) == expected_choices
        assert "bytecode signing VM" in q_sem["instructions"]

        q_work = questions[f"vh_{idx}_work"]
        assert q_work["type"] == "noul"
        assert "criteria" not in q_work
        assert "bytecode signing VM" in q_work["instructions"]

    answers = {
        "vh_5_sem": {"type": "choice", "choice": "dispatcher_glue", "confidence": 0.95},
        "vh_5_work": {"type": "noul", "noul": 0.08, "confidence": 0.93},
        "vh_6_sem": {"type": "choice", "choice": "crypto_or_hash", "confidence": 0.91},
        "vh_6_work": {"type": "noul", "noul": 0.94, "confidence": 0.92},
        "vh_7_sem": {"type": "choice", "choice": "jni_or_ext_call", "confidence": 0.88},
        "vh_7_work": {"type": "noul", "noul": 0.78, "confidence": 0.84},
    }
    rows = postprocess(answers)
    assert [r["index"] for r in rows] == [6, 7, 5]
    assert rows[0]["handler_kind"] == "crypto_or_hash"
    assert rows[0]["is_non_trivial"] == 0.94
    assert rows[0]["is_noise"] is False

    assert rows[1]["handler_kind"] == "jni_or_ext_call"
    assert rows[1]["is_noise"] is False

    assert rows[2]["handler_kind"] == "dispatcher_glue"
    assert rows[2]["is_non_trivial"] == 0.08
    assert rows[2]["is_noise"] is True


def test_missing_answers_handled_gracefully() -> None:
    _, obf_post = build_preset("obfuscation_kind", [{"name": "fn_x"}])
    obf_rows = obf_post({})
    assert len(obf_rows) == 1
    assert obf_rows[0]["obfuscation_kind"] is None
    assert obf_rows[0]["deobf_priority_score"] == 0.0
    assert obf_rows[0]["is_obfuscated"] is False

    _, vm_post = build_preset("vm_handler_semantics", [{"name": "h_x"}])
    vm_rows = vm_post({})
    assert len(vm_rows) == 1
    assert vm_rows[0]["handler_kind"] is None
    assert vm_rows[0]["is_non_trivial"] == 0.0
    assert vm_rows[0]["is_noise"] is False


@pytest.mark.parametrize("preset_name", ["obfuscation_kind", "vm_handler_semantics"])
def test_presets_build_valid_decision_client_batches(preset_name: str) -> None:
    captured_payloads: list[dict[str, Any]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_payloads.append(body)
        answers: dict[str, Any] = {}
        for qid, q in body["questions"].items():
            if q["type"] == "choice":
                answers[qid] = {
                    "type": "choice",
                    "choice": next(iter(q["criteria"])),
                    "confidence": 0.9,
                }
            elif q["type"] == "score":
                answers[qid] = {"type": "score", "score": 3.0, "confidence": 0.85}
            else:
                answers[qid] = {"type": "noul", "noul": 0.8, "confidence": 0.88}
        return httpx.Response(
            200,
            json={
                "answers": answers,
                "usage": {"input_tokens": 120, "output_tokens": 0},
            },
        )

    http_client = httpx.Client(transport=httpx.MockTransport(_handler))
    client = DecisionClient(api_key="test-key", http_client=http_client)
    try:
        items = [{"name": "cand_0", "address": "0x1000"}, {"name": "cand_1", "address": "0x2000"}]
        questions, postprocess = build_preset(preset_name, items)
        res = client.evaluate("shared context", questions)
        assert res.output_tokens == 0
        assert res.requests_made == 1
        assert len(captured_payloads) == 1
        assert set(captured_payloads[0]["questions"]) == set(questions)

        rows = postprocess(res.answers)
        assert len(rows) == 2
        assert all(row["confidence"] > 0.0 for row in rows)
    finally:
        http_client.close()
