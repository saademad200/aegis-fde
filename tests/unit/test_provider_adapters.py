from __future__ import annotations

import json
from collections.abc import Callable

import httpx
import pytest
from tenacity.wait import wait_none

from aegis.adapters.gemini_adapter import GeminiEmbeddingAdapter, GeminiLLMAdapter
from aegis.adapters.gemini_ollama import OllamaEmbeddingAdapter, OllamaLLMAdapter
from aegis.adapters.resilience import SimpleCircuitBreaker
from aegis.domain.algorithms import TenantTokenBucket
from aegis.domain.errors import CircuitOpenError, ProviderTransientError, ProviderUnavailableError
from aegis.domain.models import EMBEDDING_DIM, TokenBudget

BUDGET = TokenBudget(max_input_tokens=2000, max_output_tokens=300)
API_KEY = "test-key-not-real"


def _client(handler: Callable[[httpx.Request], httpx.Response]) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _gemini_ok(text: str = '{"ok": true}') -> httpx.Response:
    return httpx.Response(
        200,
        json={
            "candidates": [{"content": {"parts": [{"text": text}]}, "finishReason": "STOP"}],
            "usageMetadata": {"promptTokenCount": 120, "candidatesTokenCount": 30},
            "modelVersion": "gemini-test-001",
            "someFutureField": {"ignored": True},
        },
    )


def _gemini(client: httpx.AsyncClient, **kwargs: object) -> GeminiLLMAdapter:
    return GeminiLLMAdapter(
        client,
        api_key=API_KEY,
        model="gemini-test",
        key_bucket=TenantTokenBucket(rate_per_second=100.0, burst_capacity=100.0),
        wait=wait_none(),
        **kwargs,  # type: ignore[arg-type]
    )


async def test_gemini_parses_candidate_json_and_usage() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _gemini_ok('{"summary": "x"}')

    async with _client(handler) as client:
        result = await _gemini(client).generate_structured(
            system_prompt="sys", untrusted_xml="<untrusted_data>q</untrusted_data>", budget=BUDGET
        )
    assert result.raw_text == '{"summary": "x"}'
    assert (result.input_tokens, result.output_tokens) == (120, 30)
    assert result.model_id == "gemini-test-001"
    body = json.loads(seen[0].content)
    assert body["generationConfig"]["responseMimeType"] == "application/json"
    assert body["generationConfig"]["maxOutputTokens"] == 300
    assert body["systemInstruction"]["parts"][0]["text"] == "sys"


async def test_gemini_api_key_in_header_never_in_url() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _gemini_ok()

    async with _client(handler) as client:
        await _gemini(client).generate_structured(
            system_prompt="s", untrusted_xml="u", budget=BUDGET
        )
    assert seen[0].headers["x-goog-api-key"] == API_KEY
    assert API_KEY not in str(seen[0].url)
    assert "key=" not in str(seen[0].url)


async def test_gemini_retries_429_then_succeeds() -> None:
    responses = iter([httpx.Response(429), httpx.Response(429), _gemini_ok()])
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return next(responses)

    async with _client(handler) as client:
        result = await _gemini(client).generate_structured(
            system_prompt="s", untrusted_xml="u", budget=BUDGET
        )
    assert len(calls) == 3
    assert result.raw_text == '{"ok": true}'


async def test_gemini_400_not_retried_and_breaker_stays_closed() -> None:
    calls = []
    breaker = SimpleCircuitBreaker(failure_threshold=1)

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(400, json={"error": {"message": "bad request"}})

    async with _client(handler) as client:
        with pytest.raises(ProviderUnavailableError, match="HTTP 400"):
            await _gemini(client, breaker=breaker).generate_structured(
                system_prompt="s", untrusted_xml="u", budget=BUDGET
            )
    assert len(calls) == 1
    assert breaker.is_open is False


async def test_breaker_opens_after_five_transient_failures_and_short_circuits() -> None:
    calls = []
    breaker = SimpleCircuitBreaker(failure_threshold=5, cooldown_seconds=60.0)

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(503)

    async with _client(handler) as client:
        adapter = _gemini(client, breaker=breaker, max_attempts=1)
        for _ in range(5):
            with pytest.raises(ProviderTransientError):
                await adapter.generate_structured(
                    system_prompt="s", untrusted_xml="u", budget=BUDGET
                )
        with pytest.raises(CircuitOpenError):
            await adapter.generate_structured(system_prompt="s", untrusted_xml="u", budget=BUDGET)
    assert len(calls) == 5  # the sixth call never touched the network


async def test_breaker_half_opens_after_cooldown() -> None:
    now = [0.0]
    breaker = SimpleCircuitBreaker(failure_threshold=2, cooldown_seconds=10.0, clock=lambda: now[0])
    breaker.record_failure()
    breaker.record_failure()
    with pytest.raises(CircuitOpenError):
        breaker.check()
    now[0] = 11.0
    breaker.check()  # half-open probe allowed
    breaker.record_failure()  # a single failed probe re-opens immediately
    assert breaker.is_open


async def test_gemini_key_bucket_paces_when_empty() -> None:
    clock = [0.0]
    slept: list[float] = []

    async def fake_sleep(seconds: float) -> None:
        slept.append(seconds)
        clock[0] += seconds

    async with _client(lambda request: _gemini_ok()) as client:
        adapter = GeminiLLMAdapter(
            client,
            api_key=API_KEY,
            model="gemini-test",
            key_bucket=TenantTokenBucket(rate_per_second=1.0, burst_capacity=1.0),
            wait=wait_none(),
            sleep=fake_sleep,
            clock=lambda: clock[0],
        )
        await adapter.generate_structured(system_prompt="s", untrusted_xml="u", budget=BUDGET)
        await adapter.generate_structured(system_prompt="s", untrusted_xml="u", budget=BUDGET)
    assert slept and slept[0] > 0


async def test_gemini_empty_candidate_yields_empty_text_for_schema_gate() -> None:
    async with _client(lambda request: httpx.Response(200, json={"candidates": []})) as client:
        result = await _gemini(client).generate_structured(
            system_prompt="s", untrusted_xml="u", budget=BUDGET
        )
    assert result.raw_text == ""


async def test_gemini_embedding_requests_768_dimensions() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"embedding": {"values": [0.1] * EMBEDDING_DIM}})

    async with _client(handler) as client:
        adapter = GeminiEmbeddingAdapter(
            client,
            api_key=API_KEY,
            model="gemini-embedding-test",
            key_bucket=TenantTokenBucket(rate_per_second=100.0, burst_capacity=100.0),
            wait=wait_none(),
        )
        values = await adapter.embed_query("p1 outage")
    assert len(values) == EMBEDDING_DIM
    body = json.loads(seen[0].content)
    assert body["outputDimensionality"] == EMBEDDING_DIM
    assert body["taskType"] == "RETRIEVAL_QUERY"


async def test_ollama_returns_message_content_not_envelope() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/chat"
        return httpx.Response(
            200,
            json={
                "model": "qwen2.5:7b",
                "message": {"role": "assistant", "content": '{"summary": "s"}'},
                "prompt_eval_count": 50,
                "eval_count": 12,
                "done": True,
            },
        )

    async with _client(handler) as client:
        adapter = OllamaLLMAdapter(
            client, base_url="http://ollama.test", model="qwen2.5:7b", wait=wait_none()
        )
        result = await adapter.generate_structured(
            system_prompt="s", untrusted_xml="u", budget=BUDGET
        )
    assert result.raw_text == '{"summary": "s"}'
    assert (result.input_tokens, result.output_tokens, result.model_id) == (50, 12, "qwen2.5:7b")


async def test_ollama_transport_error_is_transient_and_retried() -> None:
    attempts = []

    def handler(request: httpx.Request) -> httpx.Response:
        attempts.append(request)
        if len(attempts) < 3:
            raise httpx.ConnectError("refused", request=request)
        return httpx.Response(200, json={"embeddings": [[0.0] * EMBEDDING_DIM]})

    async with _client(handler) as client:
        adapter = OllamaEmbeddingAdapter(
            client, base_url="http://ollama.test", model="nomic-embed-text", wait=wait_none()
        )
        values = await adapter.embed_query("hello")
    assert len(attempts) == 3
    assert len(values) == EMBEDDING_DIM
