"""Detached Ed25519 signatures over compliance dossiers (ADR-016).

A dossier's canonical bytes are already hashed into an append-only log, which proves a hash
existed at a time. A signature adds authorship: it proves the bytes came from this Aegis
deployment and not from anyone who could write to the database. The two together let an
outside auditor trust a dossier without trusting the server that served it.

The signing key is separate from the A2A agent-card key (its own seed, its own `kid`), so a
dossier signature can never be mistaken for an agent-card signature and vice versa. The
signature is self-contained: it carries the public JWK and the URL where that key is
published, so a verifier confirms the `kid` independently and then checks the bytes offline.
This module signs bytes and holds no dossier types, so it stays within the security layer.
"""

from __future__ import annotations

import hashlib
from typing import Final

from pydantic import BaseModel, ConfigDict

from aegis.domain.errors import SecurityViolationError
from aegis.security.jws import (
    Ed25519Signer,
    Jwk,
    Jwks,
    sign_detached,
    verify_detached,
)

DOSSIER_JWS_TYP: Final = "aegis-compliance-dossier+jws"


class DossierSignature(BaseModel):
    """A detached JWS over a dossier's exact bytes, with the key needed to verify it."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    payload_sha256: str  # hex SHA-256 of the signed dossier.json bytes
    protected: str  # base64url JWS protected header (alg=EdDSA, kid, typ)
    signature: str  # base64url Ed25519 signature
    key: Jwk  # the public key that verifies `signature`
    jwks_url: str  # where that key is published, to confirm its kid independently


def sign_dossier(dossier_json: bytes, signer: Ed25519Signer, *, jwks_url: str) -> DossierSignature:
    protected, signature = sign_detached(
        dossier_json, signer, extra_header={"typ": DOSSIER_JWS_TYP}
    )
    return DossierSignature(
        payload_sha256=hashlib.sha256(dossier_json).hexdigest(),
        protected=protected,
        signature=signature,
        key=signer.jwk,
        jwks_url=jwks_url,
    )


def verify_dossier_signature(dossier_json: bytes, sig: DossierSignature) -> bool:
    """Offline check anyone can run: the bytes hash as claimed and the signature verifies.

    Returns False rather than raising, so a verifier can report a tampered dossier plainly.
    Trust in the key itself comes from matching `sig.key.kid` against the JWKS at
    `sig.jwks_url`; that fetch is the caller's to make.
    """
    if hashlib.sha256(dossier_json).hexdigest() != sig.payload_sha256:
        return False
    try:
        verify_detached(
            dossier_json,
            sig.protected,
            sig.signature,
            Jwks(keys=(sig.key,)),
            required_header={"typ": DOSSIER_JWS_TYP},
        )
    except SecurityViolationError:  # bad alg, unknown kid, malformed or invalid signature
        return False
    return True
