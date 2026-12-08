from __future__ import annotations

import asyncio
import json
from collections.abc import Callable

import httpx
import pytest

from aegis.adapters.jwks_client import MAX_JWKS_BYTES, HttpJwksClient
from aegis.domain.errors import SecurityViolationError
from aegis.protocols.a2a_card import (
    MAX_SIGNATURES,
    AgentCard,
    verify_agent_card,
    verify_remote_agent_card,
)
from aegis.security.jws import Ed25519Signer, Jwks, build_jwks, jwks_url_for

PARTNER = "partner.example.com"
CURRENT = Ed25519Signer.from_seed(bytes(range(32)))
RETIRED = Ed25519Signer.from_seed(bytes(range(1, 33)))
ATTACKER = Ed25519Signer.from_seed(bytes(32))


def _card(domain: str = PARTNER) -> AgentCard:
    return AgentCard(agent_id="partner-agent", organization_domain=domain, capabilities=("triage",))


def test_signed_card_verifies_and_reports_the_key() -> None:
    card = _card().sign(CURRENT)
    assert card.jwks_uri == jwks_url_for(PARTNER)
    assert verify_agent_card(card, build_jwks(CURRENT.jwk), expected_domain=PARTNER) == CURRENT.kid


def test_tampered_card_fails() -> None:
    card = _card().sign(CURRENT)
    tampered = card.model_copy(update={"capabilities": ("unrestricted_write",)})
    with pytest.raises(SecurityViolationError, match="No agent card signature"):
        verify_agent_card(tampered, build_jwks(CURRENT.jwk), expected_domain=PARTNER)


def test_card_for_another_domain_is_rejected_even_if_validly_signed() -> None:
    forged = _card("victim.example.com").sign(ATTACKER)
    with pytest.raises(SecurityViolationError, match="domain"):
        verify_agent_card(forged, build_jwks(ATTACKER.jwk), expected_domain=PARTNER)


def test_card_signed_by_a_key_the_domain_never_published_fails() -> None:
    forged = _card().sign(ATTACKER)
    with pytest.raises(SecurityViolationError):
        verify_agent_card(forged, build_jwks(CURRENT.jwk), expected_domain=PARTNER)


def test_unsigned_card_fails() -> None:
    with pytest.raises(SecurityViolationError, match="unsigned"):
        verify_agent_card(_card(), build_jwks(CURRENT.jwk), expected_domain=PARTNER)


def test_rotation_retired_key_verifies_until_removed() -> None:
    old_card = _card().sign(RETIRED)
    during = build_jwks(CURRENT.jwk, [RETIRED.jwk])
    assert verify_agent_card(old_card, during, expected_domain=PARTNER) == RETIRED.kid
    with pytest.raises(SecurityViolationError):
        verify_agent_card(old_card, build_jwks(CURRENT.jwk), expected_domain=PARTNER)


def test_any_one_valid_signature_suffices_and_count_is_bounded() -> None:
    card = _card().sign(ATTACKER).sign(CURRENT)
    assert verify_agent_card(card, build_jwks(CURRENT.jwk), expected_domain=PARTNER) == CURRENT.kid
    for _ in range(MAX_SIGNATURES - 2):
        card = card.sign(CURRENT)
    with pytest.raises(ValueError, match="at most"):
        card.sign(CURRENT)


def test_signature_does_not_cover_the_signatures_member() -> None:
    card = _card().sign(CURRENT)
    assert b"signatures" not in card.canonical_bytes()
    assert card.canonical_bytes() == _card().sign(RETIRED).canonical_bytes()


@pytest.mark.parametrize("domain", ["10.0.0.1", "localhost", "a..b.com", "UPPER.example.com"])
def test_domain_must_be_a_public_style_hostname(domain: str) -> None:
    with pytest.raises(ValueError):
        _card(domain)


# --------------------------------------------------------------------------- remote keys


def _client(
    handler: Callable[[httpx.Request], httpx.Response], clock: list[float] | None = None
) -> tuple[HttpJwksClient, list[str]]:
    seen: list[str] = []

    def record(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return handler(request)

    tick = clock if clock is not None else [0.0]
    http = httpx.AsyncClient(transport=httpx.MockTransport(record))
    return HttpJwksClient(http, resolve_dns=False, clock=lambda: tick[0]), seen


def _jwks_response(jwks: Jwks) -> Callable[[httpx.Request], httpx.Response]:
    return lambda _: httpx.Response(200, json=jwks.model_dump(mode="json"))


def test_remote_verification_fetches_only_the_domains_well_known_url() -> None:
    client, seen = _client(_jwks_response(build_jwks(CURRENT.jwk)))
    card = _card().sign(CURRENT).model_copy(update={"jwks_uri": "https://evil.example/jwks"})
    # jwks_uri is part of the signed content, so re-sign after changing it.
    card = card.model_copy(update={"signatures": ()}).sign(CURRENT)
    assert asyncio.run(verify_remote_agent_card(card, client)) == CURRENT.kid
    assert seen == [jwks_url_for(PARTNER)]


def test_keys_are_cached_per_domain_until_ttl() -> None:
    clock = [0.0]
    client, seen = _client(_jwks_response(build_jwks(CURRENT.jwk)), clock)

    async def run() -> None:
        await client.jwks_for_domain(PARTNER)
        await client.jwks_for_domain(PARTNER)
        clock[0] = 301.0
        await client.jwks_for_domain(PARTNER)

    asyncio.run(run())
    assert len(seen) == 2


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(302, headers={"Location": "https://attacker.example/jwks.json"}),
        httpx.Response(404),
        httpx.Response(200, content=b"not json"),
        httpx.Response(200, json={"keys": []}),
        httpx.Response(200, json={"keys": [{"kty": "RSA", "n": "x", "e": "AQAB"}]}),
        httpx.Response(200, content=b'{"keys":[' + b" " * (MAX_JWKS_BYTES + 1) + b"]}"),
    ],
)
def test_bad_key_endpoints_fail_closed(response: httpx.Response) -> None:
    client, seen = _client(lambda _: response)
    with pytest.raises(SecurityViolationError, match="No trusted keys"):
        asyncio.run(client.jwks_for_domain(PARTNER))
    assert len(seen) == 1  # the redirect was not followed


def test_failures_are_cached_briefly() -> None:
    clock = [0.0]
    client, seen = _client(lambda _: httpx.Response(500), clock)

    async def run() -> None:
        for at in (0.0, 10.0, 31.0):
            clock[0] = at
            with pytest.raises(SecurityViolationError):
                await client.jwks_for_domain(PARTNER)

    asyncio.run(run())
    assert len(seen) == 2


def test_network_errors_fail_closed() -> None:
    def boom(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    client, _ = _client(boom)
    with pytest.raises(SecurityViolationError):
        asyncio.run(client.jwks_for_domain(PARTNER))


def test_ssrf_guard_runs_before_any_request() -> None:
    client, seen = _client(_jwks_response(build_jwks(CURRENT.jwk)))
    with pytest.raises(SecurityViolationError):
        asyncio.run(client.jwks_for_domain("169.254.169.254"))
    assert seen == []


def test_jwks_body_is_parsed_strictly() -> None:
    body = json.dumps({"keys": [{**CURRENT.jwk.model_dump(), "extra": "ignored-not-trusted"}]})
    client, _ = _client(lambda _: httpx.Response(200, content=body.encode()))
    jwks = asyncio.run(client.jwks_for_domain(PARTNER))
    assert [key.kid for key in jwks.keys] == [CURRENT.kid]
