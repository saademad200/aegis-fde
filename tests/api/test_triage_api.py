from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Iterator
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from aegis.bootstrap import Container, build_container
from aegis.config import Settings
from aegis.protocols.rest_api import canonical_get_payload, create_app
from aegis.security.webhook import compute_webhook_signature
from aegis.worker import run_worker_once

SECRET = "api-test-webhook-secret"


@pytest.fixture
def container() -> Container:
    return build_container(Settings(_env_file=None, webhook_secret=SECRET))  # type: ignore[call-arg]


@pytest.fixture
def client(container: Container) -> Iterator[TestClient]:
    with TestClient(create_app(container)) as test_client:
        yield test_client


def _signed_post(client: TestClient, body: bytes, *, secret: str = SECRET) -> object:
    ts = int(time.time())
    return client.post(
        "/api/v1/triage",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-Aegis-Timestamp": str(ts),
            "X-Aegis-Signature": compute_webhook_signature(secret, ts, body),
        },
    )


def _body(org: str, key: str = "idem-key-0001", query: str = "What is the P1 SLA?") -> bytes:
    return json.dumps({"organization_id": org, "idempotency_key": key, "query": query}).encode()


def _signed_get(client: TestClient, path: str, org: str) -> object:
    ts = int(time.time())
    query = f"organization_id={org}"
    sig = compute_webhook_signature(SECRET, ts, canonical_get_payload("GET", path, query))
    return client.get(
        f"{path}?{query}", headers={"X-Aegis-Timestamp": str(ts), "X-Aegis-Signature": sig}
    )


def test_bad_signature_rejected_before_body_parsing(client: TestClient) -> None:
    response = _signed_post(client, b"{not json", secret="wrong-secret")
    assert response.status_code == 401  # type: ignore[attr-defined]


def test_missing_signature_headers_return_401(client: TestClient) -> None:
    response = client.post("/api/v1/triage", content=_body(str(uuid4())))
    assert response.status_code == 401


def test_oversized_body_rejected_with_413(client: TestClient) -> None:
    response = _signed_post(client, b"x" * (64 * 1024 + 1))
    assert response.status_code == 413  # type: ignore[attr-defined]


def test_signed_but_invalid_body_returns_422_without_echoing_input(client: TestClient) -> None:
    body = json.dumps({"organization_id": "nope", "idempotency_key": "k", "query": "SECRET-ECHO"})
    response = _signed_post(client, body.encode())
    assert response.status_code == 422  # type: ignore[attr-defined]
    assert "SECRET-ECHO" not in response.text  # type: ignore[attr-defined]


def test_signed_triage_returns_202_with_run_id(client: TestClient) -> None:
    response = _signed_post(client, _body(str(uuid4())))
    assert response.status_code == 202  # type: ignore[attr-defined]
    payload = response.json()  # type: ignore[attr-defined]
    assert payload["state"] == "RECEIVED"
    assert len(payload["run_id"]) == 36


def test_replay_returns_same_run_id(client: TestClient) -> None:
    org = str(uuid4())
    first = _signed_post(client, _body(org)).json()  # type: ignore[attr-defined]
    replay = _signed_post(client, _body(org))
    assert replay.status_code == 202  # type: ignore[attr-defined]
    assert replay.headers["Idempotent-Replayed"] == "true"  # type: ignore[attr-defined]
    assert replay.json()["run_id"] == first["run_id"]  # type: ignore[attr-defined]


def test_key_reuse_with_different_body_returns_422(client: TestClient) -> None:
    org = str(uuid4())
    _signed_post(client, _body(org, query="first question"))
    response = _signed_post(client, _body(org, query="a different question"))
    assert response.status_code == 422  # type: ignore[attr-defined]


def test_worker_once_completes_queued_run(client: TestClient, container: Container) -> None:
    org = str(uuid4())
    run_id = _signed_post(client, _body(org)).json()["run_id"]  # type: ignore[attr-defined]
    processed = asyncio.run(run_worker_once(container.store, container.workflow))
    assert processed == 1
    response = _signed_get(client, f"/api/v1/runs/{run_id}", org)
    assert response.status_code == 200  # type: ignore[attr-defined]
    run = response.json()  # type: ignore[attr-defined]
    assert run["state"] == "COMPLETED"
    assert len(run["structured_output"]["cited_chunk_ids"]) == 1


def test_get_run_is_tenant_scoped(client: TestClient) -> None:
    run_id = _signed_post(client, _body(str(uuid4()))).json()["run_id"]  # type: ignore[attr-defined]
    response = _signed_get(client, f"/api/v1/runs/{run_id}", str(uuid4()))
    assert response.status_code == 404  # type: ignore[attr-defined]


def test_get_signature_is_bound_to_resource(client: TestClient) -> None:
    org = str(uuid4())
    ts = int(time.time())
    sig = compute_webhook_signature(
        SECRET,
        ts,
        canonical_get_payload("GET", f"/api/v1/runs/{uuid4()}", f"organization_id={org}"),
    )
    response = client.get(
        f"/api/v1/runs/{uuid4()}?organization_id={org}",
        headers={"X-Aegis-Timestamp": str(ts), "X-Aegis-Signature": sig},
    )
    assert response.status_code == 401


def test_openapi_documents_triage_request_schema(client: TestClient) -> None:
    spec = client.get("/openapi.json").json()
    schema = spec["paths"]["/api/v1/triage"]["post"]["requestBody"]["content"]["application/json"]
    assert set(schema["schema"]["properties"]) == {"organization_id", "idempotency_key", "query"}


def test_lifespan_owns_runtime_when_no_container_injected() -> None:
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    with TestClient(create_app(settings=settings)) as test_client:
        assert test_client.get("/health").json()["storage"] == "memory"
