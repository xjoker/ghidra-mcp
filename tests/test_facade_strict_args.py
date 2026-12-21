from __future__ import annotations

import pytest

from ghidra_mcp.facade import _split_for_params
from ghidra_mcp.tools.navigation import ToolInputError


def test_split_for_params_forwards_known_params() -> None:
    params = {"program_id", "address", "timeout_seconds"}
    out = _split_for_params(
        {"program_id": "p1", "address": "0x1000", "timeout_seconds": 30},
        params,
    )
    assert out == {"program_id": "p1", "address": "0x1000", "timeout_seconds": 30}


def test_split_for_params_routes_extra_into_args_when_supported() -> None:
    params = {"action", "program_id", "args"}
    out = _split_for_params(
        {
            "action": "solve",
            "program_id": "p1",
            "length": 16,
            "ignored_none": None,
            "args": {"existing": 1, "length": 32},
        },
        params,
    )
    assert out == {
        "action": "solve",
        "program_id": "p1",
        "args": {"existing": 1, "length": 32},
    }


def test_split_for_params_ignores_none_defaults_without_args() -> None:
    params = {"action", "program_id"}
    out = _split_for_params(
        {"action": "status", "program_id": "p1", "file_id": None, "code": None},
        params,
    )
    assert out == {"action": "status", "program_id": "p1"}


def test_split_for_params_rejects_unknown_and_misspelled_args() -> None:
    params = {"program_id", "address", "timeout_seconds"}
    with pytest.raises(ToolInputError) as exc_info:
        _split_for_params(
            {"program_id": "p1", "address": "0x1000", "timout_seconds": 15, "bogus_flag": True},
            params,
        )
    msg = str(exc_info.value)
    assert "timout_seconds" in msg
    assert "bogus_flag" in msg
    assert "did you mean: timeout_seconds?" in msg
    assert "address, program_id, timeout_seconds" in msg
