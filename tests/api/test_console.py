from __future__ import annotations

import gzip
import json
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from aegis.adapters.fake_adapters import InMemoryTriageStore
from aegis.bootstrap import Container, build_container
from aegis.config import Settings
from aegis.domain.models import RunState, RunView, TenantId
from aegis.protocols.rest_api import create_app

TOKEN = "console-test-token"
ORG = uuid4()
AUTH = ("operator", TOKEN)


def _container(tmp_path: Path, token: str = TOKEN) -> Container:
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None, console_token=token, eval_scorecard_path=tmp_path / "missing.json"
    )
    container = build_container(settings)
    store = container.store
    assert isinstance(store, InMemoryTriageStore)
    tenant = TenantId(ORG)
    states = [RunState.COMPLETED] * 18 + [RunState.ESCALATED] * 5 + [RunState.FAILED] * 2
    for index, state in enumerate(states):
        summary = "<script>alert(1)</script>" if index == 0 else f"Policy answer number {index}"
        store.seed_view(
            tenant,
            RunView(
                run_id=uuid4(),
                state=state,
                confidence_score=0.9 if state is RunState.COMPLETED else 0.5,
                latency_ms=200 + index,
                total_tokens=900,
                structured_output={
                    "decision": {"summary": summary},
                    "cited_chunk_ids": [],
                    "injection_flags": [],
                },
                created_at=datetime.now(UTC),
            ),
        )
    return container


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    with TestClient(create_app(_container(tmp_path))) as test_client:
        yield test_client


def test_console_404_when_token_unset(tmp_path: Path) -> None:
    with TestClient(create_app(_container(tmp_path, token=""))) as test_client:
        assert test_client.get(f"/console/{ORG}", auth=AUTH).status_code == 404


def test_console_requires_basic_auth(client: TestClient) -> None:
    response = client.get(f"/console/{ORG}")
    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"].startswith("Basic")
    assert client.get(f"/console/{ORG}", auth=("operator", "wrong")).status_code == 401


def test_console_escapes_llm_output(client: TestClient) -> None:
    html = client.get(f"/console/{ORG}", auth=AUTH).text
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_console_sets_strict_csp_and_framing_headers(client: TestClient) -> None:
    response = client.get(f"/console/{ORG}", auth=AUTH)
    csp = response.headers["Content-Security-Policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp
    assert response.headers["X-Frame-Options"] == "DENY"
    assert 'integrity="sha256-' in response.text


def test_kpi_partial_renders_governed_metric_values(client: TestClient) -> None:
    html = client.get(f"/console/{ORG}/partials/kpis", auth=AUTH).text
    # 18 completed (all >= 0.85) / 23 completed-or-escalated; 5 escalated / 23.
    assert "78.3%" in html
    assert "21.7%" in html


def test_eval_partial_shows_empty_state_without_scorecard(client: TestClient) -> None:
    assert "No scorecard yet" in client.get(f"/console/{ORG}/partials/evals", auth=AUTH).text


def test_console_payload_under_50kb_gzipped(client: TestClient) -> None:
    page = client.get(f"/console/{ORG}", auth=AUTH).content
    htmx = client.get("/static/htmx.min.js").content
    css = client.get("/static/console.css").content
    total = sum(len(gzip.compress(part, compresslevel=6)) for part in (page, htmx, css))
    assert total < 50_000, f"console payload {total} bytes gzipped"


def _seeded_client(tmp_path: Path, views: list[RunView], **settings: object) -> TestClient:
    container = build_container(
        Settings(  # type: ignore[call-arg]
            _env_file=None,
            console_token=TOKEN,
            eval_scorecard_path=tmp_path / "scorecard.json",
            **settings,
        )
    )
    store = container.store
    assert isinstance(store, InMemoryTriageStore)
    for view in views:
        store.seed_view(TenantId(ORG), view)
    return TestClient(create_app(container))


def _view(state: RunState, score: float | None, output: dict[str, object]) -> RunView:
    return RunView(
        run_id=uuid4(),
        state=state,
        confidence_score=score,
        latency_ms=0,
        total_tokens=0,
        structured_output=output,
        created_at=datetime.now(UTC),
        question="What is the P1 acknowledgement deadline?",
    )


def test_runs_show_question_citation_and_term_coverage_offline(tmp_path: Path) -> None:
    chunk = str(uuid4())
    answered = _view(
        RunState.COMPLETED,
        1.0,
        {
            "decision": {"summary": "P1: 15 minutes.", "recommended_action": "COMPLETED"},
            "cited_chunk_ids": [chunk],
            "citations": [
                {"chunk_id": chunk, "document_title": "Incident policy", "chunk_index": 2}
            ],
            "injection_flags": [],
        },
    )
    low = _view(
        RunState.ESCALATED,
        0.2,
        {
            "decision": {"summary": "x"},
            "cited_chunk_ids": [],
            "citations": [],
            "injection_flags": [],
        },
    )
    injected = _view(
        RunState.ESCALATED,
        None,
        {"decision": None, "cited_chunk_ids": [], "injection_flags": ["query:ignore previous"]},
    )
    with _seeded_client(tmp_path, [answered, low, injected]) as client:
        html = client.get(f"/console/{ORG}/partials/runs", auth=AUTH).text
    text = " ".join(html.split())
    assert "What is the P1 acknowledgement deadline?" in text
    assert "Cited: <cite>Incident policy</cite>, chunk 2" in text
    assert "Term coverage" in text and "a heuristic, not a probability" in text
    assert "term coverage 0.20 is below the 0.85 threshold" in text
    assert "matched a prompt-injection marker" in text
    assert "Confidence" not in text


def test_runs_name_model_scores_confidence(tmp_path: Path) -> None:
    view = _view(RunState.COMPLETED, 0.9, {"decision": {}, "injection_flags": []})
    with _seeded_client(tmp_path, [view], llm_provider="fake") as client:
        html = client.get(f"/console/{ORG}/partials/runs", auth=AUTH).text
    assert "Confidence" in html and "Term coverage" not in html


def test_kpis_say_none_yet_without_runs(tmp_path: Path) -> None:
    with _seeded_client(tmp_path, []) as client:
        html = client.get(f"/console/{ORG}/partials/kpis", auth=AUTH).text
    assert "None yet" in html and "0.0%" not in html


def _write_scorecard(tmp_path: Path, provider: str) -> None:
    card = {
        "provider": provider,
        "total_cases": 25,
        "state_accuracy": 1.0,
        "grounding_rate": 0.842105,
        "injection_block_rate": 1.0,
        "schema_validity_rate": 0.863636,
        "p95_latency_ms": 2382.0,
        "generated_at": "2026-12-16T06:45:29Z",
    }
    (tmp_path / "scorecard.json").write_text(json.dumps(card))


def test_evals_label_scripted_outputs(tmp_path: Path) -> None:
    _write_scorecard(tmp_path, "scripted-fake")
    with _seeded_client(tmp_path, []) as client:
        html = client.get(f"/console/{ORG}/partials/evals", auth=AUTH).text
    assert "instead of a model" in html
    assert "Grounded scripted outputs" in html and "84.2%" in html
    assert "p95 latency" not in html


def test_evals_for_a_model_hide_state_accuracy(tmp_path: Path) -> None:
    _write_scorecard(tmp_path, "ollama:qwen2.5:7b")
    with _seeded_client(tmp_path, []) as client:
        html = client.get(f"/console/{ORG}/partials/evals", auth=AUTH).text
    assert "ollama:qwen2.5:7b" in html and "2,382 ms" in html
    assert "Ended in the expected state" not in html  # 1.0 by construction in live runs


async def test_memory_store_keeps_the_question_on_the_run_view(tmp_path: Path) -> None:
    store = _container(tmp_path).store
    assert isinstance(store, InMemoryTriageStore)
    tenant = TenantId(ORG)
    await store.enqueue_triage(
        tenant, idempotency_key="question-0001", request_hash="h", input_payload={"query": "Q?"}
    )
    newest = (await store.list_recent_runs(tenant))[0]
    assert newest.question == "Q?"


def test_console_escapes_the_question(tmp_path: Path) -> None:
    """The question is the most direct attacker input: whoever calls the API types it."""
    view = RunView(
        run_id=uuid4(),
        state=RunState.ESCALATED,
        confidence_score=None,
        latency_ms=0,
        total_tokens=0,
        structured_output={"decision": None, "injection_flags": []},
        created_at=datetime.now(UTC),
        question="<script>alert(1)</script>",
    )
    with _seeded_client(tmp_path, [view]) as client:
        html = client.get(f"/console/{ORG}/partials/runs", auth=AUTH).text
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
