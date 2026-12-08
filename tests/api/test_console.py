from __future__ import annotations

import gzip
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
