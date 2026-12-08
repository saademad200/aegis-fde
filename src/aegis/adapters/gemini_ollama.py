from __future__ import annotations

import time
from typing import Any

import httpx
from tenacity import retry, retry_if_exception_type, stop_after_attempt, wait_random_exponential

from aegis.domain.errors import ProviderRateLimitError, ProviderUnavailableError
from aegis.domain.models import TokenBudget


class SimpleCircuitBreaker:
    """Opens after N consecutive provider failures to protect latency and free-tier quotas."""

    def __init__(self, failure_threshold: int = 5, cooldown_seconds: float = 30.0) -> None:
        self._threshold = failure_threshold
        self._cooldown = cooldown_seconds
        self._failures = 0
        self._opened_at: float | None = None

    def check(self) -> None:
        if self._opened_at is None:
            return
        if time.monotonic() - self._opened_at >= self._cooldown:
            self._opened_at = None
            self._failures = 0
            return
        raise ProviderUnavailableError("Upstream LLM circuit breaker is open")

    def record_success(self) -> None:
        self._failures = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._failures += 1
        if self._failures >= self._threshold:
            self._opened_at = time.monotonic()


class OllamaLLMAdapter:
    """Local zero-cost Ollama JSON adapter with circuit breaker and full-jitter retries."""

    def __init__(self, base_url: str, model: str) -> None:
        self._base_url = base_url.rstrip("/")
        self._model = model
        self._cb = SimpleCircuitBreaker()

    @retry(
        retry=retry_if_exception_type(ProviderRateLimitError),
        wait=wait_random_exponential(multiplier=0.5, max=8.0),
        stop=stop_after_attempt(3),
        reraise=True,
    )
    async def generate_structured(
        self,
        *,
        system_prompt: str,
        untrusted_xml: str,
        budget: TokenBudget,
    ) -> dict[str, Any]:
        self._cb.check()
        payload = {
            "model": self._model,
            "format": "json",
            "stream": False,
            "options": {"num_predict": budget.max_output_tokens},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": untrusted_xml},
            ],
        }
        try:
            async with httpx.AsyncClient(timeout=httpx.Timeout(30.0)) as client:
                resp = await client.post(f"{self._base_url}/api/chat", json=payload)
            if resp.status_code == 429:
                raise ProviderRateLimitError("Upstream rate limit hit")
            resp.raise_for_status()
            self._cb.record_success()
            data: dict[str, Any] = resp.json()
            return data
        except ProviderRateLimitError:
            raise
        except httpx.HTTPError as exc:
            self._cb.record_failure()
            raise ProviderUnavailableError(f"Ollama call failed: {exc}") from exc
