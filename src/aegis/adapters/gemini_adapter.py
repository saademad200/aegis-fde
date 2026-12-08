"""Gemini Developer API adapters over raw httpx (no SDK: smaller RAM and import footprint).

REST surface (v1beta):
* `POST /models/{model}:generateContent` with `systemInstruction`, `contents`, and
  `generationConfig.responseMimeType = "application/json"`. The decision schema is enforced
  by the system prompt and parsed once, by the workflow, with Pydantic (`extra="forbid"`).
  The JSON text lives at `candidates[0].content.parts[*].text`; token counts in `usageMetadata`.
* `POST /models/{model}:embedContent` with `taskType = "RETRIEVAL_QUERY"` and
  `outputDimensionality = 768` (matches `halfvec(768)`), returning `embedding.values`.

Free-tier rules enforced here: the API key travels only in the `x-goog-api-key` header (never
in a URL, where it would be logged); every HTTP attempt, retries included, is paced through one
provider-wide token bucket, because Gemini quotas apply per project, not per tenant. Free-tier
prompts may be used by Google to improve its products, so `Settings` refuses to enable this
adapter unless `AEGIS_GEMINI_SYNTHETIC_DATA_ONLY=true` acknowledges synthetic data only.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Sequence
from typing import Final

import httpx
from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel
from tenacity.wait import wait_base

from aegis.adapters.resilience import (
    DEFAULT_WAIT,
    GLOBAL_KEY,
    Clock,
    SimpleCircuitBreaker,
    Sleep,
    pace,
    post_json,
    resilient_call,
)
from aegis.domain.algorithms import TenantTokenBucket
from aegis.domain.models import EMBEDDING_DIM, LLMResult, TokenBudget

GEMINI_BASE_URL: Final = "https://generativelanguage.googleapis.com/v1beta"


class _Envelope(BaseModel):
    model_config = ConfigDict(extra="ignore", alias_generator=to_camel, populate_by_name=True)


class _Part(_Envelope):
    text: str = ""


class _Content(_Envelope):
    parts: list[_Part] = Field(default_factory=list)


class _Candidate(_Envelope):
    content: _Content | None = None
    finish_reason: str | None = None


class _Usage(_Envelope):
    prompt_token_count: int = 0
    candidates_token_count: int = 0


class _GenerateResponse(_Envelope):
    candidates: list[_Candidate] = Field(default_factory=list)
    usage_metadata: _Usage = Field(default_factory=_Usage)
    model_version: str | None = None


class _Embedding(_Envelope):
    values: list[float]


class _EmbedResponse(_Envelope):
    embedding: _Embedding


class GeminiLLMAdapter:
    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        api_key: str,
        model: str,
        key_bucket: TenantTokenBucket,
        breaker: SimpleCircuitBreaker | None = None,
        wait: wait_base = DEFAULT_WAIT,
        max_attempts: int = 3,
        base_url: str = GEMINI_BASE_URL,
        sleep: Sleep = asyncio.sleep,
        clock: Clock = time.monotonic,
    ) -> None:
        self._client = client
        self._api_key = api_key
        self._model = model
        self._bucket = key_bucket
        self._breaker = breaker or SimpleCircuitBreaker()
        self._wait = wait
        self._max_attempts = max_attempts
        self._base_url = base_url.rstrip("/")
        self._sleep = sleep
        self._clock = clock

    async def generate_structured(
        self,
        *,
        system_prompt: str,
        untrusted_xml: str,
        budget: TokenBudget,
    ) -> LLMResult:
        body = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": untrusted_xml}]}],
            "generationConfig": {
                "responseMimeType": "application/json",
                "temperature": 0.0,
                "maxOutputTokens": budget.max_output_tokens,
            },
        }

        async def call() -> LLMResult:
            await pace(self._bucket, GLOBAL_KEY, sleep=self._sleep, clock=self._clock)
            response = await post_json(
                self._client,
                f"{self._base_url}/models/{self._model}:generateContent",
                provider="gemini",
                json_body=body,
                headers={"x-goog-api-key": self._api_key},
            )
            data = _GenerateResponse.model_validate(response.json())
            # A safety-blocked or empty candidate yields "" -> the workflow records schema_invalid.
            text = ""
            if data.candidates and data.candidates[0].content is not None:
                text = "".join(part.text for part in data.candidates[0].content.parts)
            return LLMResult(
                raw_text=text,
                input_tokens=data.usage_metadata.prompt_token_count,
                output_tokens=data.usage_metadata.candidates_token_count,
                model_id=data.model_version or self._model,
            )

        return await resilient_call(
            call, breaker=self._breaker, wait=self._wait, max_attempts=self._max_attempts
        )


class GeminiEmbeddingAdapter:
    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        api_key: str,
        model: str,
        key_bucket: TenantTokenBucket,
        breaker: SimpleCircuitBreaker | None = None,
        wait: wait_base = DEFAULT_WAIT,
        base_url: str = GEMINI_BASE_URL,
        sleep: Sleep = asyncio.sleep,
        clock: Clock = time.monotonic,
    ) -> None:
        self._client = client
        self._api_key = api_key
        self._model = model
        self._bucket = key_bucket
        self._breaker = breaker or SimpleCircuitBreaker()
        self._wait = wait
        self._base_url = base_url.rstrip("/")
        self._sleep = sleep
        self._clock = clock

    async def embed_query(self, text: str) -> Sequence[float]:
        body = {
            "model": f"models/{self._model}",
            "content": {"parts": [{"text": text}]},
            "taskType": "RETRIEVAL_QUERY",
            "outputDimensionality": EMBEDDING_DIM,
        }

        async def call() -> Sequence[float]:
            await pace(self._bucket, GLOBAL_KEY, sleep=self._sleep, clock=self._clock)
            response = await post_json(
                self._client,
                f"{self._base_url}/models/{self._model}:embedContent",
                provider="gemini",
                json_body=body,
                headers={"x-goog-api-key": self._api_key},
            )
            return _EmbedResponse.model_validate(response.json()).embedding.values

        return await resilient_call(call, breaker=self._breaker, wait=self._wait)
