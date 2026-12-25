"""Async HTTP client for the Gemini Decisions API (gemini-decision-1)."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

import httpx

from .config import DEFAULT_DECISION_MODEL, DEFAULT_DECISIONS_URL

MAX_QUESTIONS_PER_REQUEST = 1000
_TRANSIENT_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
_MAX_RETRIES = 3


class DecisionAPIError(RuntimeError):
    """Raised when Gemini Decisions API returns an error or malformed payload."""


@dataclass(frozen=True, slots=True)
class DecisionResult:
    answers: dict[str, dict[str, Any]]
    input_tokens: int
    output_tokens: int
    requests_made: int


def make_noul_question(instructions: str) -> dict[str, Any]:
    return {"type": "noul", "instructions": instructions}


def make_choice_question(instructions: str, criteria: Mapping[str, str]) -> dict[str, Any]:
    if not 2 <= len(criteria) <= 255:
        raise ValueError("choice criteria must contain 2..255 entries")
    return {"type": "choice", "instructions": instructions, "criteria": dict(criteria)}


def make_score_question(instructions: str, criteria: Sequence[str]) -> dict[str, Any]:
    if isinstance(criteria, str | bytes) or not 2 <= len(criteria) <= 255:
        raise ValueError("score criteria must be a sequence of 2..255 level descriptions")
    return {"type": "score", "instructions": instructions, "criteria": [str(c) for c in criteria]}


def _chunk_questions(
    questions: Mapping[str, dict[str, Any]],
    *,
    chunk_size: int = MAX_QUESTIONS_PER_REQUEST,
) -> list[dict[str, dict[str, Any]]]:
    items = list(questions.items())
    return [dict(items[i : i + chunk_size]) for i in range(0, len(items), chunk_size)]


def _sum_input_tokens(usage: Mapping[str, Any] | None) -> int:
    if not isinstance(usage, Mapping):
        return 0
    for key in ("total_input_tokens", "input_tokens"):
        val = usage.get(key)
        if isinstance(val, int | float) and not isinstance(val, bool):
            return int(val)
    by_modality = usage.get("input_tokens_by_modality")
    if isinstance(by_modality, Mapping):
        return sum(
            int(v)
            for v in by_modality.values()
            if isinstance(v, int | float) and not isinstance(v, bool)
        )
    if isinstance(by_modality, list):
        return sum(
            int(item["tokens"])
            for item in by_modality
            if isinstance(item, Mapping)
            and isinstance(item.get("tokens"), int | float)
            and not isinstance(item.get("tokens"), bool)
        )
    return 0


def _sum_output_tokens(usage: Mapping[str, Any] | None) -> int:
    if not isinstance(usage, Mapping):
        return 0
    for key in ("total_output_tokens", "output_tokens"):
        val = usage.get(key)
        if isinstance(val, int | float) and not isinstance(val, bool):
            return int(val)
    return 0


class GeminiDecisionClient:
    """Thin async client for POST /v1beta/decisions with chunking and bounded retries."""

    def __init__(
        self,
        *,
        api_key: str,
        decisions_url: str = DEFAULT_DECISIONS_URL,
        model: str = DEFAULT_DECISION_MODEL,
        timeout_seconds: float = 30.0,
        max_concurrent_requests: int = 4,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.api_key = api_key
        self.decisions_url = decisions_url
        self.model = model
        self.timeout_seconds = timeout_seconds
        self._semaphore = asyncio.Semaphore(max(1, max_concurrent_requests))
        self._owns_client = http_client is None
        self._client = http_client or httpx.AsyncClient(timeout=timeout_seconds)

    async def aclose(self) -> None:
        if self._owns_client:
            await self._client.aclose()

    async def evaluate(
        self,
        shared_input: str | list[dict[str, Any]],
        questions: Mapping[str, dict[str, Any]],
    ) -> DecisionResult:
        """Evaluate 1..N independent typed questions against a shared input."""

        if not questions:
            return DecisionResult(answers={}, input_tokens=0, output_tokens=0, requests_made=0)
        chunks = _chunk_questions(questions)
        responses = await asyncio.gather(
            *(self._post_chunk(shared_input, chunk) for chunk in chunks)
        )
        merged_answers: dict[str, dict[str, Any]] = {}
        total_in = 0
        total_out = 0
        for payload in responses:
            answers = payload.get("answers")
            if not isinstance(answers, dict):
                raise DecisionAPIError("Decisions API 响应缺少 answers 对象")
            merged_answers.update(answers)
            usage = payload.get("usage")
            total_in += _sum_input_tokens(usage)
            total_out += _sum_output_tokens(usage)
        return DecisionResult(
            answers=merged_answers,
            input_tokens=total_in,
            output_tokens=total_out,
            requests_made=len(chunks),
        )

    async def _post_chunk(
        self,
        shared_input: str | list[dict[str, Any]],
        questions: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        body = {
            "model": self.model,
            "input": shared_input,
            "questions": questions,
        }
        headers = {
            "x-goog-api-key": self.api_key,
            "Content-Type": "application/json",
        }
        last_error: Exception | None = None
        async with self._semaphore:
            for attempt in range(_MAX_RETRIES):
                try:
                    response = await self._client.post(
                        self.decisions_url,
                        headers=headers,
                        json=body,
                        timeout=self.timeout_seconds,
                    )
                except httpx.HTTPError as exc:
                    last_error = exc
                    if attempt + 1 < _MAX_RETRIES:
                        await asyncio.sleep(0.25 * (2**attempt))
                        continue
                    raise DecisionAPIError(f"Decisions API 网络错误：{exc}") from exc

                if response.status_code in _TRANSIENT_STATUS_CODES:
                    last_error = DecisionAPIError(
                        f"Decisions API 返回瞬态 HTTP {response.status_code}: {response.text[:300]}"
                    )
                    if attempt + 1 < _MAX_RETRIES:
                        await asyncio.sleep(0.25 * (2**attempt))
                        continue
                    raise last_error

                if response.status_code >= 400:
                    raise DecisionAPIError(
                        f"Decisions API 返回 HTTP {response.status_code}: {response.text[:400]}"
                    )
                try:
                    data = response.json()
                except ValueError as exc:
                    raise DecisionAPIError(
                        f"Decisions API 返回非 JSON 响应：{response.text[:200]}"
                    ) from exc
                if not isinstance(data, dict):
                    raise DecisionAPIError("Decisions API 响应顶层必须是 JSON 对象")
                return data
        raise DecisionAPIError(f"Decisions API 调用失败：{last_error}")
