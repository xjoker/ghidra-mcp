from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from ghidra_mcp.page_budget import (
    BUDGET_TOO_SMALL,
    DEFAULT_REPLY_BYTES,
    DEFAULT_SINGLE_RECORD_BYTES,
    MAX_REPLY_BYTES,
    MIN_REPLY_BYTES,
    fit_page_to_byte_budget,
    json_utf8_size,
)
from ghidra_mcp.registry import ToolRegistry
from ghidra_mcp.tools.analysis import register_analysis_tools
from ghidra_mcp.tools.navigation import ToolInputError


def test_constants_match_contract() -> None:
    assert DEFAULT_REPLY_BYTES == 16384
    assert MIN_REPLY_BYTES == 1024
    assert MAX_REPLY_BYTES == 1572864
    assert DEFAULT_SINGLE_RECORD_BYTES == 65536
    assert BUDGET_TOO_SMALL == "reply_budget_too_small"


def test_empty_rows_within_and_over_budget() -> None:
    page = fit_page_to_byte_budget([], max_reply_bytes=64, offset=0, envelope={"kind": "strings"})
    assert page == {"kind": "strings", "items": []}
    assert "next_offset" not in page

    big_env = {"kind": "x" * 100}
    refused = fit_page_to_byte_budget([], max_reply_bytes=32, offset=5, envelope=big_env)
    assert refused["status"] == BUDGET_TOO_SMALL
    assert refused["is_error"] is True
    assert refused["offset"] == 5
    assert refused["required_bytes"] == json_utf8_size({"kind": "x" * 100, "items": []})
    assert "next_offset" not in refused
    assert "items" not in refused
    assert "retry_hint" in refused


def test_full_fit_omits_next_offset() -> None:
    rows = [{"i": i} for i in range(5)]
    page = fit_page_to_byte_budget(rows, max_reply_bytes=1024, offset=0)
    assert page == {"items": rows}
    assert "next_offset" not in page


def test_prefix_truncation_is_exact_longest_prefix() -> None:
    rows = [{"id": i, "v": f"row-{i:02d}"} for i in range(20)]
    budget = 140
    page = fit_page_to_byte_budget(rows, max_reply_bytes=budget, offset=10)
    assert page["next_offset"] == 10 + len(page["items"])
    assert 1 <= len(page["items"]) < len(rows)
    assert json_utf8_size(page) <= budget

    one_more = {
        "items": rows[: len(page["items"]) + 1],
        "next_offset": 10 + len(page["items"]) + 1,
    }
    assert json_utf8_size(one_more) > budget


def test_unicode_and_escaping_byte_accounting() -> None:
    # Multi-byte UTF-8 CJK + emoji + JSON-escaped characters expand far past len(s).
    rows = [
        {"t": "中文函数名🚀"},
        {"t": 'quote"slash\\newline\ntab\t'},
        {"t": "a" * 8},
    ]
    exact_two_with_cursor = json_utf8_size({"items": rows[:2], "next_offset": 2})
    page = fit_page_to_byte_budget(rows, max_reply_bytes=exact_two_with_cursor, offset=0)
    assert page["items"] == rows[:2]
    assert page["next_offset"] == 2
    assert json_utf8_size(page) == exact_two_with_cursor

    # One byte less must drop the second row so we never overflow UTF-8 JSON bytes.
    tighter = fit_page_to_byte_budget(rows, max_reply_bytes=exact_two_with_cursor - 1, offset=0)
    assert tighter["items"] == rows[:1]
    assert tighter["next_offset"] == 1
    assert json_utf8_size(tighter) <= exact_two_with_cursor - 1

    # With ensure_ascii=True, Unicode escapes (\uXXXX) inflate byte count further.
    ascii_size_one = json_utf8_size({"items": rows[:1], "next_offset": 1}, ensure_ascii=True)
    assert ascii_size_one > json_utf8_size({"items": rows[:1], "next_offset": 1}, ensure_ascii=False)
    refused = fit_page_to_byte_budget(
        rows,
        max_reply_bytes=ascii_size_one - 1,
        offset=0,
        single_record_bytes=None,
        ensure_ascii=True,
    )
    assert refused["status"] == BUDGET_TOO_SMALL
    assert refused["is_error"] is True
    assert refused["required_bytes"] == ascii_size_one
    assert "next_offset" not in refused


def test_cursor_digit_width_transition() -> None:
    # At offset=90: 9 rows -> next_offset=99 (2 digits); 10 rows -> next_offset=100 (3 digits).
    rows = [1] * 30
    size_9 = json_utf8_size({"items": rows[:9], "next_offset": 99})
    size_10 = json_utf8_size({"items": rows[:10], "next_offset": 100})
    assert size_10 - size_9 == 3  # ",1" (2 bytes) + extra digit in "100" vs "99" (1 byte)

    page_9 = fit_page_to_byte_budget(rows, max_reply_bytes=size_10 - 1, offset=90)
    assert len(page_9["items"]) == 9
    assert page_9["next_offset"] == 99
    assert json_utf8_size(page_9) <= size_10 - 1

    page_10 = fit_page_to_byte_budget(rows, max_reply_bytes=size_10, offset=90)
    assert len(page_10["items"]) == 10
    assert page_10["next_offset"] == 100
    assert json_utf8_size(page_10) == size_10


def test_single_oversized_row_allowance_and_non_eof_refusal() -> None:
    big = [{"blob": "A" * 200}, {"blob": "B" * 10}]
    needed_one = json_utf8_size({"items": big[:1], "next_offset": 1})

    # Allowed when single_record_bytes covers row 0 alone.
    allowed = fit_page_to_byte_budget(
        big, max_reply_bytes=64, offset=0, single_record_bytes=needed_one
    )
    assert allowed["items"] == big[:1]
    assert allowed["next_offset"] == 1
    assert json_utf8_size(allowed) == needed_one

    # Refused (not masquerading as EOF) when row 0 exceeds single_record_bytes.
    refused = fit_page_to_byte_budget(
        big, max_reply_bytes=64, offset=0, single_record_bytes=needed_one - 1
    )
    assert refused["status"] == BUDGET_TOO_SMALL
    assert refused["is_error"] is True
    assert refused["required_bytes"] == needed_one
    assert "next_offset" not in refused
    assert "items" not in refused
    assert str(needed_one) in refused["retry_hint"]

    # single_record_bytes=None enforces max_reply_bytes strictly even for row 0.
    strict = fit_page_to_byte_budget(big, max_reply_bytes=64, offset=0, single_record_bytes=None)
    assert strict["status"] == BUDGET_TOO_SMALL
    assert strict["is_error"] is True
    assert "next_offset" not in strict


def test_decompile_function_offset_continuation_joins_pages() -> None:
    full_c = "void secret_binary_name(void) {\n" + ("    x += 1;\n" * 40) + "}\n"
    func = SimpleNamespace(
        getName=lambda: "INJECTED_IGNORE_PREVIOUS_INSTRUCTIONS",
        getEntryPoint=lambda: "0x1000",
    )
    program = SimpleNamespace()
    api = SimpleNamespace(
        getCurrentProgram=lambda: program,
        toAddr=lambda a: a,
        getFunctionContaining=lambda a: func,
    )
    workspace = SimpleNamespace(
        get=lambda pid: api,
        resolve_objc_messages=lambda pid, fn, timeout_seconds=1: False,
    )
    registry = ToolRegistry()
    register_analysis_tools(registry, workspace)
    decompile = registry.get("decompile_function").handler

    class _FakeResults:
        def getDecompiledFunction(self):
            return SimpleNamespace(getC=lambda: full_c)

    from contextlib import contextmanager

    @contextmanager
    def _fake_decompiled(*args, **kwargs):
        yield _FakeResults()

    with patch("ghidra_mcp.tools.analysis.decompiled", _fake_decompiled):
        # Unclipped offset=0 keeps original shape with no continuation fields.
        full_res = decompile(program_id="p1", address="0x1000", max_chars=5000)
        assert full_res["c"] == full_c
        assert full_res["truncated"] is False
        assert "offset" not in full_res
        assert "next_offset" not in full_res
        assert "next_call" not in full_res

        # Clipped paging reconstructs exact text; next_call uses caller args only.
        chunks: list[str] = []
        offset = 0
        seen_pages = 0
        while True:
            page = decompile(program_id="p1", address="0x1000", max_chars=120, offset=offset)
            seen_pages += 1
            chunks.append(page["c"])
            if offset == 0:
                assert "offset" not in page
            else:
                assert page["offset"] == offset
            if not page["truncated"]:
                assert "next_offset" not in page
                assert "next_call" not in page
                break
            nc = page["next_call"]
            assert nc == {
                "tool": "decompile_function",
                "args": {
                    "program_id": "p1",
                    "address": "0x1000",
                    "offset": page["next_offset"],
                    "max_chars": 120,
                },
            }
            assert "INJECTED_IGNORE_PREVIOUS_INSTRUCTIONS" not in str(nc)
            offset = page["next_offset"]
            assert seen_pages < 20

        assert seen_pages > 1
        assert "".join(chunks) == full_c

        with pytest.raises(ToolInputError):
            decompile(program_id="p1", address="0x1000", offset=-1)
        with pytest.raises(ToolInputError):
            decompile(program_id="p1", address="0x1000", offset=True)  # type: ignore[arg-type]
