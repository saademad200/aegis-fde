from __future__ import annotations

import gzip
import hashlib
import io
import json
import time
import zipfile
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlencode
from uuid import UUID, uuid4

import httpx
import pytest
from compliance_data import HOSTILE_SUMMARY, LOG4J_PURL, OSV_BY_PURL, cyclonedx_sbom, kev_catalog
from fastapi.testclient import TestClient

from aegis.adapters.advisory_feeds import InMemoryAdvisoryFeed
from aegis.bootstrap import Container, build_container
from aegis.config import Settings
from aegis.protocols.tenant_auth import canonical_get_payload
from aegis.security.webhook import compute_webhook_signature
from aegis.security.webhook_keys import derive_webhook_secret

MASTER = "compliance-api-test-master-key"
TOKEN = "compliance-console-token"
ORG = str(uuid4())
OTHER = str(uuid4())
BASE = "/api/v1/compliance/watchlists"


def _settings(**overrides: Any) -> Settings:
    fields: dict[str, Any] = {"webhook_master_key": MASTER, "console_token": TOKEN}
    fields.update(overrides)
    return Settings(_env_file=None, **fields)  # type: ignore[call-arg]


def _feed() -> InMemoryAdvisoryFeed:
    return InMemoryAdvisoryFeed(OSV_BY_PURL, kev_catalog(datetime.now(UTC).date()))


def _container(**overrides: Any) -> Container:
    return build_container(_settings(**overrides), advisories=_feed())


@pytest.fixture
def client() -> Iterator[TestClient]:
    from aegis.protocols.rest_api import create_app

    with TestClient(create_app(_container())) as test_client:
        yield test_client


def _key(org: str) -> str:
    return derive_webhook_secret(MASTER, UUID(org), 1)


def _body(org: str = ORG, **overrides: Any) -> bytes:
    payload: dict[str, Any] = {
        "organization_id": org,
        "framework": "MEDTECH_POSTMARKET",
        "sbom_json": cyclonedx_sbom(),
    }
    payload.update(overrides)
    return json.dumps(payload).encode()


def _compile(
    client: TestClient,
    body: bytes | None = None,
    *,
    org: str = ORG,
    watchlist: str = "pump-gateway",
    secret: str | None = None,
) -> httpx.Response:
    raw = _body(org) if body is None else body
    ts = int(time.time())
    return client.post(
        f"{BASE}/{watchlist}/dossiers",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "X-Aegis-Organization": org,
            "X-Aegis-Timestamp": str(ts),
            "X-Aegis-Signature": compute_webhook_signature(secret or _key(org), ts, raw),
        },
    )


def _get(client: TestClient, path: str, org: str = ORG, **params: str) -> httpx.Response:
    query = urlencode({"organization_id": org, **params})
    ts = int(time.time())
    sig = compute_webhook_signature(_key(org), ts, canonical_get_payload("GET", path, query))
    return client.get(
        f"{path}?{query}", headers={"X-Aegis-Timestamp": str(ts), "X-Aegis-Signature": sig}
    )


def test_compile_then_download_the_exact_hashed_bytes(client: TestClient) -> None:
    created = _compile(client)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["summary"]["findings_total"] == 3
    assert body["unmatched_evaluations"] == []
    assert body["dossier"]["watchlist_id"] == "pump-gateway"

    exported = _get(client, f"{BASE}/pump-gateway/dossier")
    assert exported.status_code == 200
    assert hashlib.sha256(exported.content).hexdigest() == body["dossier_sha256"]
    assert exported.headers["X-Aegis-Dossier-SHA256"] == body["dossier_sha256"]
    assert exported.headers["Content-Disposition"].startswith(
        'attachment; filename="aegis-dossier-pump-gateway-'
    )

    markdown = _get(client, f"{BASE}/pump-gateway/dossier", format="md")
    assert markdown.headers["content-type"].startswith("text/markdown")
    assert HOSTILE_SUMMARY not in markdown.text

    archive = _get(client, f"{BASE}/pump-gateway/dossier", format="zip")
    assert archive.headers["content-type"] == "application/zip"
    with zipfile.ZipFile(io.BytesIO(archive.content)) as zf:
        assert zf.read("dossier.json") == exported.content
        assert zf.read("dossier.md") == markdown.content
    again = _get(client, f"{BASE}/pump-gateway/dossier", format="zip")
    assert again.content == archive.content


def test_list_and_countdowns(client: TestClient) -> None:
    assert _compile(client).status_code == 201
    listed = _get(client, BASE)
    assert listed.status_code == 200
    (row,) = listed.json()
    assert (row["watchlist_id"], row["framework"], row["findings_total"]) == (
        "pump-gateway",
        "MEDTECH_POSTMARKET",
        3,
    )
    since = (datetime.now(UTC) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    report = _get(client, f"{BASE}/pump-gateway/countdowns", since=since)
    assert report.status_code == 200, report.text
    data = report.json()
    assert data["counts"]["ON_TRACK"] == 4
    assert {c["advisory_id"] for c in data["clocks"]} == {"CVE-2021-44228", "CVE-2026-0001"}
    assert len(data["deltas"]) == 4  # every clock started after `since`
    future = (datetime.now(UTC) + timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert _get(client, f"{BASE}/pump-gateway/countdowns", since=future).status_code == 422
    naive = _get(client, f"{BASE}/pump-gateway/countdowns", since="2026-01-01T00:00:00")
    assert naive.status_code == 422


def test_tenants_cannot_read_each_other(client: TestClient) -> None:
    assert _compile(client).status_code == 201
    assert _get(client, f"{BASE}/pump-gateway/dossier", org=OTHER).status_code == 404
    assert _get(client, BASE, org=OTHER).json() == []


def test_authentication_and_tenant_binding(client: TestClient) -> None:
    assert _compile(client, secret="whsec_wrong").status_code == 401
    assert _compile(client, body=b"{not json", secret="whsec_wrong").status_code == 401
    mismatch = _compile(client, body=_body(org=OTHER))
    assert mismatch.status_code == 403
    unsigned = client.get(f"{BASE}/pump-gateway/dossier?organization_id={ORG}")
    assert unsigned.status_code == 401
    path = f"{BASE}/pump-gateway/dossier"
    ts = int(time.time())
    signed_json = compute_webhook_signature(
        _key(ORG), ts, canonical_get_payload("GET", path, f"organization_id={ORG}")
    )
    swapped = client.get(
        f"{path}?organization_id={ORG}&format=zip",
        headers={"X-Aegis-Timestamp": str(ts), "X-Aegis-Signature": signed_json},
    )
    assert swapped.status_code == 401  # the signature binds the exact query


@pytest.mark.parametrize(
    ("overrides", "fragment"),
    [
        ({"sbom_json": "{}"}, "Unrecognised SBOM"),
        ({"framework": "FEDRAMP_CR26_VDR"}, "fedramp_class"),
        ({"evidence": {"nope": {"present": True}}}, "Unknown evidence"),
        ({"framework": "SOC2"}, "framework"),
        ({"unexpected": 1}, "unexpected"),
        (
            {
                "evaluations": [
                    {
                        "advisory_id": "CVE-2021-44228",
                        "component_purl": LOG4J_PURL,
                        "evaluated_at": "2999-01-01T00:00:00Z",
                    }
                ]
            },
            "future",
        ),
    ],
)
def test_invalid_requests_are_422(
    client: TestClient, overrides: dict[str, Any], fragment: str
) -> None:
    response = _compile(client, body=_body(**overrides))
    assert response.status_code == 422
    assert fragment in response.text


def test_invalid_watchlist_id_is_rejected(client: TestClient) -> None:
    assert _compile(client, watchlist="Bad..ID!").status_code == 422
    assert _compile(client, watchlist="UPPER").status_code == 422


def test_body_cap_rate_limit_and_feed_outage() -> None:
    from aegis.protocols.rest_api import create_app

    small = _container(compliance_max_body_bytes=64 * 1024, compliance_rpm_per_tenant=1)
    with TestClient(create_app(small)) as client:
        padded = _body(sbom_json=" " * (70 * 1024) + cyclonedx_sbom())
        assert _compile(client, body=padded).status_code == 413
        assert _compile(client).status_code == 201
        assert _compile(client).status_code == 429

    offline = build_container(_settings())  # no feed injected: fails closed
    with TestClient(create_app(offline)) as client:
        response = _compile(client)
        assert response.status_code == 503
        assert response.headers["Retry-After"] == "300"
        assert _get(client, f"{BASE}/pump-gateway/dossier").status_code == 404
        assert _get(client, BASE).json() == []


# --------------------------------------------------------------------------- console tab
def test_console_compliance_tab(client: TestClient) -> None:
    auth = ("operator", TOKEN)
    assert client.get(f"/console/{ORG}/compliance").status_code == 401
    empty = client.get(f"/console/{ORG}/compliance", auth=auth)
    assert empty.status_code == 200 and "No dossiers yet" in empty.text

    evaluation = {
        "advisory_id": "CVE-2021-44228",
        "component_purl": LOG4J_PURL,
        "detected_at": (datetime.now(UTC) - timedelta(days=40)).isoformat(),
    }
    assert _compile(client, body=_body(evaluations=[evaluation])).status_code == 201

    index = client.get(f"/console/{ORG}/compliance", auth=auth)
    assert 'href="/console/' in index.text and "pump-gateway" in index.text
    assert 'aria-current="page">Compliance' in index.text

    page = client.get(f"/console/{ORG}/compliance/pump-gateway", auth=auth)
    assert page.status_code == 200
    html = page.text
    assert 'class="seg t-bad"' in html  # one 30-day FDA clock is overdue
    assert "Overdue" in html and "Needs input" in html
    assert "/export/zip" in html and "sha256" in html
    assert "Automatic re-checks are off" in html  # the test app runs no background worker
    assert page.headers["Content-Security-Policy"].startswith("default-src 'self'")
    assert len(gzip.compress(page.content)) < 50_000

    overdue = client.get(f"/console/{ORG}/compliance/pump-gateway?state=OVERDUE", auth=auth)
    assert overdue.text.count('<span class="pill t-bad">Overdue</span>') == 1
    assert "Showing 1 of 1 matching clocks" in overdue.text
    lenient = client.get(
        f"/console/{ORG}/compliance/pump-gateway?state=bogus&severity=x&kev=maybe", auth=auth
    )
    assert lenient.status_code == 200 and "Showing 4 of 4 matching" in lenient.text
    search = client.get(f"/console/{ORG}/compliance/pump-gateway?q=log4j", auth=auth)
    assert "Showing 2 of 2 matching" in search.text

    partial = client.get(
        f"/console/{ORG}/compliance/pump-gateway/partials/clocks?kev=yes", auth=auth
    )
    assert partial.status_code == 200 and "<html" not in partial.text

    archive = client.get(f"/console/{ORG}/compliance/pump-gateway/export/zip", auth=auth)
    api = _get(client, f"{BASE}/pump-gateway/dossier", format="zip")
    assert archive.content == api.content
    assert (
        client.get(f"/console/{ORG}/compliance/pump-gateway/export/exe", auth=auth).status_code
        == 422
    )
    assert client.get(f"/console/{ORG}/compliance/missing", auth=auth).status_code == 404
    assert client.get(f"/console/{OTHER}/compliance/pump-gateway", auth=auth).status_code == 404


# --------------------------------------------------------------------------- signing (ADR-016)
# A test-only Ed25519 seed (base64url of 32 bytes), distinct from the A2A key.
SIGN_SEED = "Jlq5f2V8OZ78gfN-suPLPf3kno2QlgWOCMYrN4Or0Js"


def _signing_client() -> Iterator[TestClient]:
    from aegis.protocols.rest_api import create_app

    ctr = _container(dossier_signing_key=SIGN_SEED)
    with TestClient(create_app(ctr)) as test_client:
        yield test_client


@pytest.fixture
def signing_client() -> Iterator[TestClient]:
    yield from _signing_client()


def test_unsigned_by_default(client: TestClient) -> None:
    assert _compile(client).status_code == 201
    # No signing key: the JWKS endpoint 404s and verify reports signed=false but still logged.
    assert client.get("/api/v1/compliance/signing-jwks.json").status_code == 404
    verify = _get(client, f"{BASE}/pump-gateway/dossier/verify")
    assert verify.status_code == 200, verify.text
    body = verify.json()
    assert body["signed"] is False and body["signature"] is None
    assert body["logged"] is True and body["logged_at"] is not None
    archive = _get(client, f"{BASE}/pump-gateway/dossier", format="zip")
    with zipfile.ZipFile(io.BytesIO(archive.content)) as zf:
        assert "signature.json" not in zf.namelist()


def test_signed_dossier_verifies_offline_and_against_the_log(signing_client: TestClient) -> None:
    from aegis.security.dossier_signing import DossierSignature, verify_dossier_signature

    created = _compile(signing_client)
    assert created.status_code == 201
    sha = created.json()["dossier_sha256"]

    jwks = signing_client.get("/api/v1/compliance/signing-jwks.json")
    assert jwks.status_code == 200
    (published,) = jwks.json()["keys"]

    exported = _get(signing_client, f"{BASE}/pump-gateway/dossier")
    archive = _get(signing_client, f"{BASE}/pump-gateway/dossier", format="zip")
    with zipfile.ZipFile(io.BytesIO(archive.content)) as zf:
        assert zf.read("dossier.json") == exported.content
        signature = DossierSignature.model_validate_json(zf.read("signature.json"))
    # The signature verifies against the exact bytes, and its key is the published one.
    assert verify_dossier_signature(exported.content, signature) is True
    assert signature.key.kid == published["kid"]
    assert signature.payload_sha256 == sha
    # A single flipped byte breaks verification.
    assert verify_dossier_signature(exported.content + b" ", signature) is False

    verify = _get(signing_client, f"{BASE}/pump-gateway/dossier/verify")
    vbody = verify.json()
    assert vbody["signed"] is True
    assert vbody["logged"] is True
    assert vbody["signature"]["key"]["kid"] == published["kid"]


def test_the_console_and_api_zips_match_when_signed(signing_client: TestClient) -> None:
    assert _compile(signing_client).status_code == 201
    api = _get(signing_client, f"{BASE}/pump-gateway/dossier", format="zip")
    console = signing_client.get(
        f"/console/{ORG}/compliance/pump-gateway/export/zip", auth=("operator", TOKEN)
    )
    assert console.status_code == 200
    assert console.content == api.content  # same signature file, byte for byte


# ----------------------------------------------------------------- evaluation endpoint (ADR-016)
def _evaluate(client: TestClient, body: dict[str, Any], *, watchlist: str = "pump-gateway") -> Any:
    raw = json.dumps(body).encode()
    ts = int(time.time())
    return client.post(
        f"{BASE}/{watchlist}/evaluations",
        content=raw,
        headers={
            "Content-Type": "application/json",
            "X-Aegis-Organization": ORG,
            "X-Aegis-Timestamp": str(ts),
            "X-Aegis-Signature": compute_webhook_signature(_key(ORG), ts, raw),
        },
    )


def test_record_one_evaluation_without_resubmitting_the_sbom(client: TestClient) -> None:
    assert _compile(client).status_code == 201  # no evaluations: the FDA clock needs input
    before = _get(client, f"{BASE}/pump-gateway/dossier")
    sha_before = before.headers["X-Aegis-Dossier-SHA256"]

    completed = (datetime.now(UTC) - timedelta(days=1)).isoformat()
    response = _evaluate(
        client,
        {
            "organization_id": ORG,
            "evaluation": {
                "advisory_id": "CVE-2021-44228",
                "component_purl": LOG4J_PURL,
                "detected_at": (datetime.now(UTC) - timedelta(days=5)).isoformat(),
                "completed": {"fda_customer_communication": completed},
            },
        },
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["unmatched_evaluations"] == []
    assert body["dossier_sha256"] != sha_before  # recompiled from the stored SBOM

    # The recorded completion now shows in the stored dossier.
    after = _get(client, f"{BASE}/pump-gateway/dossier")
    assert after.headers["X-Aegis-Dossier-SHA256"] == body["dossier_sha256"]


def test_evaluation_for_an_unknown_watchlist_is_404(client: TestClient) -> None:
    response = _evaluate(
        client,
        {
            "organization_id": ORG,
            "evaluation": {"advisory_id": "CVE-2021-44228", "component_purl": LOG4J_PURL},
        },
        watchlist="never-compiled",
    )
    assert response.status_code == 404


def test_evaluation_rejects_future_timestamps_and_tenant_mismatch(client: TestClient) -> None:
    assert _compile(client).status_code == 201
    future = _evaluate(
        client,
        {
            "organization_id": ORG,
            "evaluation": {
                "advisory_id": "CVE-2021-44228",
                "component_purl": LOG4J_PURL,
                "evaluated_at": "2999-01-01T00:00:00Z",
            },
        },
    )
    assert future.status_code == 422
    mismatch = _evaluate(
        client,
        {
            "organization_id": OTHER,
            "evaluation": {"advisory_id": "CVE-2021-44228", "component_purl": LOG4J_PURL},
        },
    )
    assert mismatch.status_code == 403


def test_console_escapes_untrusted_advisory_text(client: TestClient) -> None:
    body = _body(framework="FEDRAMP_CR26_VDR", fedramp_class="b")
    assert _compile(client, body=body, watchlist="cloud-app").status_code == 201
    page = client.get(f"/console/{ORG}/compliance/cloud-app", auth=("operator", TOKEN))
    assert page.status_code == 200
    assert "GHSA-mmmm-nnnn-pppp" in page.text  # the evaluation clock always applies
    assert "<script>alert(1)</script>" not in page.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text
