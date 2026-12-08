"""A2A agent cards signed with Ed25519 detached JWS (ADR-012).

Signing follows the A2A v1.0 shape: `signatures` holds detached JWS entries whose payload is
the RFC 8785 canonical form of the card *without* the `signatures` member.

A signature proves integrity, not identity. Identity comes from where the verifier gets the
key set: always `https://{organization_domain}/.well-known/jwks.json`, which binds the key to
the domain through TLS. The card's own `jwks_uri` is informational and never trusted for
verification, otherwise anyone could sign a card for any domain with their own key.
"""

from __future__ import annotations

from typing import Final, Literal, Protocol

from pydantic import BaseModel, ConfigDict, Field

from aegis.domain.errors import SecurityViolationError
from aegis.security.jws import (
    Ed25519Signer,
    Jwks,
    canonical_json,
    jwks_url_for,
    sign_detached,
    verify_detached,
)

PROTOCOL_VERSION: Final = "a2a/1.0"
CARD_PATH: Final = "/.well-known/agent-card.json"
_HOSTNAME: Final = r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
MAX_SIGNATURES: Final = 4


class AgentCardSignature(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    protected: str = Field(min_length=1, max_length=2048)
    signature: str = Field(min_length=86, max_length=86)  # 64-byte Ed25519 signature


class AgentCard(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    protocol_version: Literal["a2a/1.0"] = PROTOCOL_VERSION
    agent_id: str = Field(pattern=r"^[a-z][a-z0-9_-]{2,63}$")
    organization_domain: str = Field(max_length=253, pattern=_HOSTNAME)
    capabilities: tuple[str, ...] = Field(max_length=32)
    jwks_uri: str = Field(default="", max_length=2048)
    signatures: tuple[AgentCardSignature, ...] = Field(default=(), max_length=MAX_SIGNATURES)

    def canonical_bytes(self) -> bytes:
        return canonical_json(self.model_dump(exclude={"signatures"}, mode="json"))

    def sign(self, signer: Ed25519Signer) -> AgentCard:
        """Append a signature by `signer`, publishing the domain's JWKS URL in the header."""
        if len(self.signatures) >= MAX_SIGNATURES:
            raise ValueError(f"an agent card carries at most {MAX_SIGNATURES} signatures")
        card = (
            self
            if self.jwks_uri
            else self.model_copy(update={"jwks_uri": jwks_url_for(self.organization_domain)})
        )
        protected, signature = sign_detached(
            card.canonical_bytes(), signer, extra_header={"jku": card.jwks_uri}
        )
        entry = AgentCardSignature(protected=protected, signature=signature)
        return card.model_copy(update={"signatures": (*card.signatures, entry)})


def verify_agent_card(card: AgentCard, jwks: Jwks, *, expected_domain: str) -> str:
    """Return the `kid` of a valid signature by `expected_domain`'s keys, else raise.

    `jwks` must have been fetched from `expected_domain` (see `TrustedKeySource`).
    """
    if card.organization_domain != expected_domain:
        raise SecurityViolationError("Agent card domain does not match the key set's domain")
    if not card.signatures:
        raise SecurityViolationError("Agent card is unsigned")
    payload = card.canonical_bytes()
    for entry in card.signatures:
        try:
            header = verify_detached(payload, entry.protected, entry.signature, jwks)
        except SecurityViolationError:
            continue
        return str(header["kid"])
    raise SecurityViolationError("No agent card signature verifies against the domain's keys")


class TrustedKeySource(Protocol):
    """Fetches a domain's published JWKS over HTTPS (ports-style, satisfied structurally)."""

    async def jwks_for_domain(self, domain: str) -> Jwks: ...


async def verify_remote_agent_card(card: AgentCard, keys: TrustedKeySource) -> str:
    """Verify a card received from another organization against its own domain's keys."""
    jwks = await keys.jwks_for_domain(card.organization_domain)
    return verify_agent_card(card, jwks, expected_domain=card.organization_domain)
