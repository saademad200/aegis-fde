"""Local zero-cost Ollama adapters (development default: qwen2.5:7b + nomic-embed-text)."""

from __future__ import annotations

from collections.abc import Sequence

import httpx
from pydantic import BaseModel, ConfigDict
from tenacity.wait import wait_base

from aegis.adapters.resilience import (
    DEFAULT_WAIT,
    SimpleCircuitBreaker,
    post_json,
    resilient_call,
)
from aegis.domain.models import LLMResult, TokenBudget

__all__ = ["OllamaEmbeddingAdapter", "OllamaLLMAdapter", "SimpleCircuitBreaker"]


class _VendorEnvelope(BaseModel):
    # Tolerant reader for third-party envelopes: unknown vendor fields are ignored, while our
    # own contracts (requests, LLM decisions, eval cases) are parsed with extra="forbid".
    model_config = ConfigDict(extra="ignore")


class _OllamaMessage(_VendorEnvelope):
    content: str = ""


class _OllamaChatResponse(_VendorEnvelope):
    model: str = ""
    message: _OllamaMessage = _OllamaMessage()
    prompt_eval_count: int = 0
    eval_count: int = 0


class _OllamaEmbedResponse(_VendorEnvelope):
    embeddings: list[list[float]]


class OllamaLLMAdapter:
    """JSON-mode chat via a shared httpx client, circuit breaker and full-jitter retries."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        base_url: str,
        model: str,
        breaker: SimpleCircuitBreaker | None = None,
        wait: wait_base = DEFAULT_WAIT,
        max_attempts: int = 3,
    ) -> None:
        self._client = client
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._breaker = breaker or SimpleCircuitBreaker()
        self._wait = wait
        self._max_attempts = max_attempts

    async def generate_structured(
        self,
        *,
        system_prompt: str,
        untrusted_xml: str,
        budget: TokenBudget,
    ) -> LLMResult:
        payload = {
            "model": self._model,
            "format": "json",
            "stream": False,
            "options": {"num_predict": budget.max_output_tokens, "temperature": 0},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": untrusted_xml},
            ],
        }

        async def call() -> LLMResult:
            response = await post_json(
                self._client, f"{self._base_url}/api/chat", provider="ollama", json_body=payload
            )
            data = _OllamaChatResponse.model_validate(response.json())
            return LLMResult(
                raw_text=data.message.content,
                input_tokens=data.prompt_eval_count,
                output_tokens=data.eval_count,
                model_id=data.model or self._model,
            )

        return await resilient_call(
            call, breaker=self._breaker, wait=self._wait, max_attempts=self._max_attempts
        )


class OllamaEmbeddingAdapter:
    """`POST /api/embed`; nomic-embed-text natively returns 768 dimensions (halfvec(768))."""

    def __init__(
        self,
        client: httpx.AsyncClient,
        *,
        base_url: str,
        model: str,
        breaker: SimpleCircuitBreaker | None = None,
        wait: wait_base = DEFAULT_WAIT,
    ) -> None:
        self._client = client
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._breaker = breaker or SimpleCircuitBreaker()
        self._wait = wait

    async def embed_query(self, text: str) -> Sequence[float]:
        async def call() -> Sequence[float]:
            response = await post_json(
                self._client,
                f"{self._base_url}/api/embed",
                provider="ollama",
                json_body={"model": self._model, "input": text},
            )
            data = _OllamaEmbedResponse.model_validate(response.json())
            if not data.embeddings:
                raise ValueError("Ollama returned no embeddings")
            return data.embeddings[0]

        return await resilient_call(call, breaker=self._breaker, wait=self._wait)
