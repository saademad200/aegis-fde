from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient

from aegis.adapters.tenant_keys import InMemoryTenantKeyRegistry
from aegis.bootstrap import Container, build_container
from aegis.config import Settings
from aegis.domain.documents import SourceDocument
from aegis.domain.models import TenantId, WebhookKeyState
from aegis.protocols.a2a_card import AgentCard, verify_agent_card
from aegis.protocols.rest_api import AUTH_FAILED, canonical_get_payload, create_app
from aegis.security.jws import Ed25519Signer, b64url_encode, build_jwks, jwks_from_json
from aegis.security.webhook import compute_webhook_signature
from aegis.security.webhook_keys import derive_webhook_secret
from aegis.worker import run_worker_once

MASTER = "api-test-webhook-master-key"


def _key(org: str | UUID, version: int = 1) -> str:
    return derive_webhook_secret(MASTER, UUID(str(org)), version)


@pytest.fixture
def registry() -> InMemoryTenantKeyRegistry:
    return InMemoryTenantKeyRegistry(auto_provision=True)


@pytest.fixture
def container(registry: InMemoryTenantKeyRegistry) -> Container:
    settings = Settings(_env_file=None, webhook_master_key=MASTER)  # type: ignore[call-arg]
    return build_container(settings, tenant_keys=registry)


@pytest.fixture
def client(container: Container) -> Iterator[TestClient]:
    with TestClient(create_app(container)) as test_client:
        yield test_client


def _post(
    client: TestClient,
    body: bytes,
    *,
    org: str,
    secret: str | None = None,
    ts: int | None = None,
) -> object:
    ts = int(time.time()) if ts is None else ts
    return client.post(
        "/api/v1/triage",
        content=body,
        headers={
            "Content-Type": "application/json",
            "X-Aegis-Organization": org,
            "X-Aegis-Timestamp": str(ts),
            "X-Aegis-Signature": compute_webhook_signature(secret or _key(org), ts, body),
        },
    )


def _body(org: str, key: str = "idem-key-0001", query: str = "What is the P1 SLA?") -> bytes:
    return json.dumps({"organization_id": org, "idempotency_key": key, "query": query}).encode()


def _signed_post(client: TestClient, org: str, **kwargs: str) -> object:
    return _post(client, _body(org, **kwargs), org=org)


def _signed_get(client: TestClient, path: str, org: str, *, secret: str | None = None) -> object:
    ts = int(time.time())
    query = f"organization_id={org}"
    sig = compute_webhook_signature(
        secret or _key(org), ts, canonical_get_payload("GET", path, query)
    )
    return client.get(
        f"{path}?{query}", headers={"X-Aegis-Timestamp": str(ts), "X-Aegis-Signature": sig}
    )


# --------------------------------------------------------------------------- authentication


def test_bad_signature_rejected_before_body_parsing(client: TestClient) -> None:
    response = _post(client, b"{not json", org=str(uuid4()), secret="whsec_wrong")
    assert response.status_code == 401  # type: ignore[attr-defined]


def test_missing_signature_headers_return_401(client: TestClient) -> None:
    response = client.post("/api/v1/triage", content=_body(str(uuid4())))
    assert response.status_code == 401


def test_missing_organization_header_returns_401(client: TestClient) -> None:
    org, ts = str(uuid4()), int(time.time())
    body = _body(org)
    response = client.post(
        "/api/v1/triage",
        content=body,
        headers={
            "X-Aegis-Timestamp": str(ts),
            "X-Aegis-Signature": compute_webhook_signature(_key(org), ts, body),
        },
    )
    assert response.status_code == 401


def test_malformed_organization_header_returns_401(client: TestClient) -> None:
    response = _post(client, _body(str(uuid4())), org="not-a-uuid", secret="whsec_x")
    assert response.status_code == 401  # type: ignore[attr-defined]
    assert response.json()["detail"] == AUTH_FAILED  # type: ignore[attr-defined]


def test_one_tenants_key_cannot_act_for_another(client: TestClient) -> None:
    alpha, beta = str(uuid4()), str(uuid4())
    response = _post(client, _body(beta), org=beta, secret=_key(alpha))
    assert response.status_code == 401  # type: ignore[attr-defined]


def test_master_key_itself_is_not_a_valid_tenant_key(client: TestClient) -> None:
    org = str(uuid4())
    response = _post(client, _body(org), org=org, secret=MASTER)
    assert response.status_code == 401  # type: ignore[attr-defined]


def test_body_organization_must_match_authenticated_tenant(client: TestClient) -> None:
    alpha, beta = str(uuid4()), str(uuid4())
    response = _post(client, _body(beta), org=alpha)  # validly signed by alpha
    assert response.status_code == 403  # type: ignore[attr-defined]


def test_stale_timestamp_rejected(client: TestClient) -> None:
    org = str(uuid4())
    response = _post(client, _body(org), org=org, ts=int(time.time()) - 3600)
    assert response.status_code == 401  # type: ignore[attr-defined]
    assert "replay window" in response.json()["detail"]  # type: ignore[attr-defined]


def test_unknown_tenant_is_indistinguishable_from_bad_signature() -> None:
    known = uuid4()
    registry = InMemoryTenantKeyRegistry(
        {known: WebhookKeyState(organization_id=known, current_version=1)},
        auto_provision=False,
    )
    settings = Settings(_env_file=None, webhook_master_key=MASTER)  # type: ignore[call-arg]
    with TestClient(create_app(build_container(settings, tenant_keys=registry))) as c:
        stranger = str(uuid4())
        unknown = _post(c, _body(stranger), org=stranger)  # correctly derived, but unregistered
        forged = _post(c, _body(str(known)), org=str(known), secret="whsec_forged")
        valid = _post(c, _body(str(known)), org=str(known))
    assert unknown.status_code == forged.status_code == 401  # type: ignore[attr-defined]
    assert unknown.json() == forged.json() == {"detail": AUTH_FAILED}  # type: ignore[attr-defined]
    assert valid.status_code == 202  # type: ignore[attr-defined]


def test_rotation_keeps_previous_key_valid_during_grace(
    client: TestClient, registry: InMemoryTenantKeyRegistry
) -> None:
    org = str(uuid4())
    registry.rotate(UUID(org), grace=timedelta(hours=1), now=datetime.now(UTC))
    old = _post(client, _body(org, key="idem-key-old-001"), org=org, secret=_key(org, 1))
    new = _post(client, _body(org, key="idem-key-new-001"), org=org, secret=_key(org, 2))
    assert old.status_code == new.status_code == 202  # type: ignore[attr-defined]


def test_rotation_revokes_previous_key_after_grace(
    client: TestClient, registry: InMemoryTenantKeyRegistry
) -> None:
    org = str(uuid4())
    registry.rotate(UUID(org), grace=timedelta(0), now=datetime.now(UTC))
    old = _post(client, _body(org, key="idem-key-old-001"), org=org, secret=_key(org, 1))
    new = _post(client, _body(org, key="idem-key-new-001"), org=org, secret=_key(org, 2))
    assert old.status_code == 401  # type: ignore[attr-defined]
    assert new.status_code == 202  # type: ignore[attr-defined]


# --------------------------------------------------------------------------- intake


def test_oversized_body_rejected_with_413(client: TestClient) -> None:
    response = _post(client, b"x" * (64 * 1024 + 1), org=str(uuid4()))
    assert response.status_code == 413  # type: ignore[attr-defined]


def test_signed_but_invalid_body_returns_422_without_echoing_input(client: TestClient) -> None:
    body = json.dumps({"organization_id": "nope", "idempotency_key": "k", "query": "SECRET-ECHO"})
    response = _post(client, body.encode(), org=str(uuid4()))
    assert response.status_code == 422  # type: ignore[attr-defined]
    assert "SECRET-ECHO" not in response.text  # type: ignore[attr-defined]


def test_signed_triage_returns_202_with_run_id(client: TestClient) -> None:
    response = _signed_post(client, str(uuid4()))
    assert response.status_code == 202  # type: ignore[attr-defined]
    payload = response.json()  # type: ignore[attr-defined]
    assert payload["state"] == "RECEIVED"
    assert len(payload["run_id"]) == 36


def test_replay_returns_same_run_id(client: TestClient) -> None:
    org = str(uuid4())
    first = _signed_post(client, org).json()  # type: ignore[attr-defined]
    replay = _signed_post(client, org)
    assert replay.status_code == 202  # type: ignore[attr-defined]
    assert replay.headers["Idempotent-Replayed"] == "true"  # type: ignore[attr-defined]
    assert replay.json()["run_id"] == first["run_id"]  # type: ignore[attr-defined]


def test_key_reuse_with_different_body_returns_422(client: TestClient) -> None:
    org = str(uuid4())
    _signed_post(client, org, query="first question")
    response = _signed_post(client, org, query="a different question")
    assert response.status_code == 422  # type: ignore[attr-defined]


# --------------------------------------------------------------------------- runs


def _ingest_sla_policy(container: Container, org: str) -> None:
    policy = SourceDocument(
        external_ref="sla.md",
        title="Enterprise SLA Policy",
        pages=("# Enterprise SLA Policy\n\nSection 4.2: P1 incidents require 15-minute triage.",),
        media_type="text/markdown",
    )
    asyncio.run(container.ingestor.ingest(TenantId(UUID(org)), [policy]))


def test_worker_once_completes_queued_run(client: TestClient, container: Container) -> None:
    org = str(uuid4())
    _ingest_sla_policy(container, org)
    run_id = _signed_post(client, org).json()["run_id"]  # type: ignore[attr-defined]
    processed = asyncio.run(run_worker_once(container.store, container.workflow))
    assert processed == 1
    response = _signed_get(client, f"/api/v1/runs/{run_id}", org)
    assert response.status_code == 200  # type: ignore[attr-defined]
    run = response.json()  # type: ignore[attr-defined]
    assert run["state"] == "COMPLETED"
    assert len(run["structured_output"]["cited_chunk_ids"]) == 1
    [citation] = run["structured_output"]["citations"]
    assert citation["document_title"] == "Enterprise SLA Policy"
    assert "15-minute triage" in citation["excerpt"]


def test_a_tenant_never_retrieves_another_tenants_documents(
    client: TestClient, container: Container
) -> None:
    owner, other = str(uuid4()), str(uuid4())
    _ingest_sla_policy(container, owner)
    run_id = _signed_post(client, other).json()["run_id"]  # type: ignore[attr-defined]
    asyncio.run(run_worker_once(container.store, container.workflow))
    run = _signed_get(client, f"/api/v1/runs/{run_id}", other).json()  # type: ignore[attr-defined]
    assert run["state"] == "ESCALATED"  # nothing of its own to ground on
    assert run["structured_output"]["citations"] == []


def test_get_run_is_tenant_scoped(client: TestClient) -> None:
    run_id = _signed_post(client, str(uuid4())).json()["run_id"]  # type: ignore[attr-defined]
    response = _signed_get(client, f"/api/v1/runs/{run_id}", str(uuid4()))
    assert response.status_code == 404  # type: ignore[attr-defined]


def test_get_run_rejects_another_tenants_key(client: TestClient) -> None:
    owner, intruder = str(uuid4()), str(uuid4())
    run_id = _signed_post(client, owner).json()["run_id"]  # type: ignore[attr-defined]
    response = _signed_get(client, f"/api/v1/runs/{run_id}", owner, secret=_key(intruder))
    assert response.status_code == 401  # type: ignore[attr-defined]


def test_get_signature_is_bound_to_resource(client: TestClient) -> None:
    org = str(uuid4())
    ts = int(time.time())
    sig = compute_webhook_signature(
        _key(org),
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
    post = spec["paths"]["/api/v1/triage"]["post"]
    schema = post["requestBody"]["content"]["application/json"]
    assert set(schema["schema"]["properties"]) == {"organization_id", "idempotency_key", "query"}
    assert "X-Aegis-Organization" in {p["name"] for p in post["parameters"]}


def test_published_agent_card_verifies_against_published_jwks(client: TestClient) -> None:
    card_response = client.get("/.well-known/agent-card.json")
    jwks_response = client.get("/.well-known/jwks.json")
    assert jwks_response.headers["content-type"].startswith("application/jwk-set+json")
    assert "max-age=300" in jwks_response.headers["cache-control"]
    card = AgentCard.model_validate(card_response.json())
    jwks = jwks_from_json(jwks_response.json())
    assert verify_agent_card(card, jwks, expected_domain=card.organization_domain)


def test_jwks_publishes_retired_keys_but_signs_with_current() -> None:
    old = Ed25519Signer.from_seed(bytes(range(1, 33)))
    settings = Settings(  # type: ignore[call-arg]
        _env_file=None,
        a2a_signing_key=b64url_encode(bytes(range(32))),
        a2a_retired_public_keys=(old.jwk.x,),
    )
    with TestClient(create_app(build_container(settings))) as c:
        kids = [key["kid"] for key in c.get("/.well-known/jwks.json").json()["keys"]]
        card = AgentCard.model_validate(c.get("/.well-known/agent-card.json").json())
    assert kids == [settings.a2a_signer().kid, old.kid]
    current_only = build_jwks(settings.a2a_signer().jwk)
    signed_by = verify_agent_card(card, current_only, expected_domain=card.organization_domain)
    assert signed_by == settings.a2a_signer().kid


def test_lifespan_owns_runtime_when_no_container_injected() -> None:
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    with TestClient(create_app(settings=settings)) as test_client:
        assert test_client.get("/health").json()["storage"] == "memory"
