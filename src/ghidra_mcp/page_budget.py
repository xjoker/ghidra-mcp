"""Exact UTF-8 JSON byte-budget pagination helpers.

Inspired by `sai2fast/zword`'s `page_budget.rs`: pages are truncated to the
longest whole-row prefix whose exact serialized UTF-8 JSON byte length (including
escaping, Unicode expansion, separators, and cursor digit width) fits within the
reply budget. When the first row alone exceeds the effective budget, returns a
structured refusal dict with no `next_offset` so callers never mistake a budget
refusal for EOF.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
from typing import Any

DEFAULT_REPLY_BYTES = 16_384
MIN_REPLY_BYTES = 1_024
MAX_REPLY_BYTES = 1_572_864
DEFAULT_SINGLE_RECORD_BYTES = 65_536
BUDGET_TOO_SMALL = "reply_budget_too_small"


def json_utf8_size(value: Any, *, ensure_ascii: bool = False) -> int:
    """Return the exact UTF-8 byte length of compact JSON serialization."""
    return len(
        json.dumps(value, ensure_ascii=ensure_ascii, separators=(",", ":")).encode("utf-8")
    )


def _budget_refusal(
    *,
    offset: int,
    required_bytes: int,
    budget_bytes: int,
) -> dict[str, Any]:
    return {
        "status": BUDGET_TOO_SMALL,
        "is_error": True,
        "offset": offset,
        "required_bytes": required_bytes,
        "budget_bytes": budget_bytes,
        "retry_hint": (
            f"Page at offset {offset} requires at least {required_bytes} bytes "
            f"(budget is {budget_bytes}). Retry at the same offset with "
            f"max_reply_bytes >= {required_bytes}."
        ),
    }


def _fits_budget(
    base: Mapping[str, Any],
    rows_key: str,
    rows: list[Any],
    *,
    next_offset: int | None,
    max_reply_bytes: int,
    ensure_ascii: bool,
) -> tuple[bool, int, dict[str, Any]]:
    payload: dict[str, Any] = {**base, rows_key: rows}
    if next_offset is not None:
        payload["next_offset"] = next_offset
    size = json_utf8_size(payload, ensure_ascii=ensure_ascii)
    return size <= max_reply_bytes, size, payload


def fit_page_to_byte_budget(
    rows: Sequence[Any],
    *,
    max_reply_bytes: int = DEFAULT_REPLY_BYTES,
    offset: int = 0,
    envelope: Mapping[str, Any] | None = None,
    rows_key: str = "items",
    single_record_bytes: int | None = DEFAULT_SINGLE_RECORD_BYTES,
    ensure_ascii: bool = False,
) -> dict[str, Any]:
    """Return the longest whole-row prefix fitting `max_reply_bytes` UTF-8 JSON bytes.

    If `rows` is non-empty and row 0 alone exceeds `max(max_reply_bytes,
    single_record_bytes)` (or `max_reply_bytes` when `single_record_bytes` is
    `None`), returns a structured `reply_budget_too_small` refusal dict with
    `is_error=True`, `required_bytes`, `retry_hint`, and NO `next_offset`.
    """
    if isinstance(max_reply_bytes, bool) or not isinstance(max_reply_bytes, int) or max_reply_bytes <= 0:
        raise ValueError("max_reply_bytes must be a positive integer")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    if single_record_bytes is not None and (
        isinstance(single_record_bytes, bool)
        or not isinstance(single_record_bytes, int)
        or single_record_bytes <= 0
    ):
        raise ValueError("single_record_bytes must be a positive integer or None")
    if not rows_key or rows_key == "next_offset":
        raise ValueError(f"invalid rows_key: {rows_key!r}")

    base = dict(envelope) if envelope is not None else {}
    all_rows = list(rows)
    if not all_rows:
        fits, size, payload = _fits_budget(
            base, rows_key, [], next_offset=None,
            max_reply_bytes=max_reply_bytes, ensure_ascii=ensure_ascii,
        )
        if not fits:
            return _budget_refusal(offset=offset, required_bytes=size, budget_bytes=max_reply_bytes)
        return payload

    fits_all, all_size, all_payload = _fits_budget(
        base, rows_key, all_rows, next_offset=None,
        max_reply_bytes=max_reply_bytes, ensure_ascii=ensure_ascii,
    )
    if fits_all:
        return all_payload

    effective_single_budget = (
        max(max_reply_bytes, single_record_bytes)
        if single_record_bytes is not None
        else max_reply_bytes
    )

    if len(all_rows) == 1:
        if all_size <= effective_single_budget:
            return all_payload
        return _budget_refusal(offset=offset, required_bytes=all_size, budget_bytes=max_reply_bytes)

    fits_one, one_size, one_payload = _fits_budget(
        base, rows_key, all_rows[:1], next_offset=offset + 1,
        max_reply_bytes=max_reply_bytes, ensure_ascii=ensure_ascii,
    )
    if not fits_one:
        if one_size <= effective_single_budget:
            return one_payload
        return _budget_refusal(offset=offset, required_bytes=one_size, budget_bytes=max_reply_bytes)

    # Binary search for the longest prefix k in [1, len(all_rows) - 1] that fits
    # with its exact `next_offset = offset + k` cursor included.
    lo, hi = 1, len(all_rows) - 1
    best_payload = one_payload
    while lo <= hi:
        mid = (lo + hi) // 2
        fits_mid, _, mid_payload = _fits_budget(
            base, rows_key, all_rows[:mid], next_offset=offset + mid,
            max_reply_bytes=max_reply_bytes, ensure_ascii=ensure_ascii,
        )
        if fits_mid:
            best_payload = mid_payload
            lo = mid + 1
        else:
            hi = mid - 1
    return best_payload
