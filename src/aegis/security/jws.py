"""Detached-payload JWS with Ed25519 (RFC 7515 Appendix F, RFC 8037) and JWKS (RFC 7517).

Used for A2A agent-card signatures (ADR-012). Deliberately small: one algorithm (EdDSA over
Ed25519), no `none`, no algorithm negotiation, so algorithm-confusion attacks cannot apply.

Canonical payloads follow RFC 8785 (JCS) for the value types this project signs: objects,
arrays, strings, integers, booleans and null. Floats are rejected rather than serialised,
because JCS number formatting is where implementations most often disagree.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pydantic import BaseModel, ConfigDict, Field

from aegis.domain.errors import SecurityViolationError

ALGORITHM: Final = "EdDSA"
JWKS_PATH: Final = "/.well-known/jwks.json"
_MAX_JCS_DEPTH: Final = 32
_B64URL_ALPHABET: Final = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)


# --------------------------------------------------------------------------- encoding


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    if not text or any(c not in _B64URL_ALPHABET for c in text) or len(text) % 4 == 1:
        raise SecurityViolationError("Malformed base64url value")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError) as exc:
        raise SecurityViolationError("Malformed base64url value") from exc


def canonical_json(value: Any) -> bytes:
    """RFC 8785 canonical bytes for float-free JSON values."""
    _reject_unsupported(value, depth=0)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def _reject_unsupported(value: Any, *, depth: int) -> None:
    if depth > _MAX_JCS_DEPTH:
        raise ValueError("JSON value nested too deeply to canonicalise")
    if isinstance(value, Mapping):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("JSON object keys must be strings")
            _reject_unsupported(item, depth=depth + 1)
    elif isinstance(value, list | tuple):
        for item in value:
            _reject_unsupported(item, depth=depth + 1)
    elif isinstance(value, float):
        raise ValueError("floats are not canonicalised; sign integers or strings instead")
    elif value is not None and not isinstance(value, str | int | bool):
        raise ValueError(f"unsupported JSON type: {type(value).__name__}")


def jwks_url_for(domain: str) -> str:
    """Where a domain publishes its signing keys. The only location a verifier trusts."""
    return f"https://{domain}{JWKS_PATH}"


# --------------------------------------------------------------------------- keys


class Jwk(BaseModel):
    """An Ed25519 public key as an OKP JWK (RFC 8037 §2)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kty: Literal["OKP"] = "OKP"
    crv: Literal["Ed25519"] = "Ed25519"
    x: str = Field(min_length=43, max_length=43)
    kid: str = Field(min_length=1, max_length=128)
    use: Literal["sig"] = "sig"
    alg: Literal["EdDSA"] = "EdDSA"

    def public_key(self) -> Ed25519PublicKey:
        raw = b64url_decode(self.x)
        if len(raw) != 32:
            raise SecurityViolationError("Ed25519 public key must be 32 bytes")
        return Ed25519PublicKey.from_public_bytes(raw)


class Jwks(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    keys: tuple[Jwk, ...] = Field(max_length=16)

    def find(self, kid: str) -> Jwk | None:
        return next((key for key in self.keys if key.kid == kid), None)


def thumbprint(x: str) -> str:
    """RFC 7638 JWK thumbprint (SHA-256) of an Ed25519 public key, used as its `kid`."""
    members = {"crv": "Ed25519", "kty": "OKP", "x": x}
    return b64url_encode(hashlib.sha256(canonical_json(members)).digest())


def public_jwk(public_key: Ed25519PublicKey) -> Jwk:
    x = b64url_encode(public_key.public_bytes(Encoding.Raw, PublicFormat.Raw))
    return Jwk(x=x, kid=thumbprint(x))


def jwk_from_x(x: str) -> Jwk:
    jwk = Jwk(x=x, kid=thumbprint(x))
    jwk.public_key()  # validates length and encoding
    return jwk


@dataclass(frozen=True, slots=True)
class Ed25519Signer:
    """A private signing key plus its published JWK."""

    private_key: Ed25519PrivateKey  # gitleaks:allow (a type annotation, not key material)
    jwk: Jwk

    @classmethod
    def from_seed(cls, seed: bytes) -> Ed25519Signer:
        if len(seed) != 32:
            raise ValueError("Ed25519 seed must be exactly 32 bytes")
        private_key = Ed25519PrivateKey.from_private_bytes(seed)
        return cls(private_key=private_key, jwk=public_jwk(private_key.public_key()))

    @classmethod
    def from_b64url_seed(cls, text: str) -> Ed25519Signer:
        try:
            return cls.from_seed(b64url_decode(text))
        except SecurityViolationError as exc:
            raise ValueError("signing key must be a base64url-encoded 32-byte seed") from exc

    @property
    def kid(self) -> str:
        return self.jwk.kid


def build_jwks(current: Jwk, retired: Iterable[Jwk] = ()) -> Jwks:
    seen: dict[str, Jwk] = {current.kid: current}
    for key in retired:
        seen.setdefault(key.kid, key)
    return Jwks(keys=tuple(seen.values()))


# --------------------------------------------------------------------------- detached JWS


def sign_detached(
    payload: bytes, signer: Ed25519Signer, *, extra_header: Mapping[str, str] | None = None
) -> tuple[str, str]:
    """Return `(protected, signature)`, both base64url, for a detached-payload JWS."""
    header = {**(extra_header or {}), "alg": ALGORITHM, "kid": signer.kid}
    protected = b64url_encode(canonical_json(header))
    signing_input = f"{protected}.{b64url_encode(payload)}".encode("ascii")
    return protected, b64url_encode(signer.private_key.sign(signing_input))


def verify_detached(
    payload: bytes,
    protected: str,
    signature: str,
    jwks: Jwks,
    *,
    required_header: Mapping[str, str] | None = None,
) -> Mapping[str, Any]:
    """Verify a detached JWS against `jwks`; return its protected header, else raise.

    The header must declare `alg: EdDSA` and a `kid` present in `jwks`. Unknown `crit`
    extensions are rejected (RFC 7515 §4.1.11).
    """
    try:
        header = json.loads(b64url_decode(protected))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SecurityViolationError("Malformed JWS protected header") from exc
    if not isinstance(header, dict):
        raise SecurityViolationError("Malformed JWS protected header")
    if header.get("alg") != ALGORITHM:
        raise SecurityViolationError("Unsupported JWS algorithm")
    if "crit" in header:
        raise SecurityViolationError("Unsupported critical JWS header parameters")
    for name, expected in (required_header or {}).items():
        if header.get(name) != expected:
            raise SecurityViolationError(f"JWS header {name!r} does not match")
    kid = header.get("kid")
    jwk = jwks.find(kid) if isinstance(kid, str) else None
    if jwk is None:
        raise SecurityViolationError("JWS key id is not in the trusted key set")
    signing_input = f"{protected}.{b64url_encode(payload)}".encode("ascii")
    try:
        jwk.public_key().verify(b64url_decode(signature), signing_input)
    except InvalidSignature as exc:
        raise SecurityViolationError("Invalid JWS signature") from exc
    return header


def jwks_from_json(data: Sequence[Mapping[str, Any]] | Mapping[str, Any]) -> Jwks:
    """Parse untrusted JWKS JSON at the boundary; unknown key types are dropped, not trusted."""
    raw_keys = data.get("keys", ()) if isinstance(data, Mapping) else data
    keys: list[Jwk] = []
    for raw in raw_keys if isinstance(raw_keys, Sequence) else ():
        if isinstance(raw, Mapping) and raw.get("kty") == "OKP" and raw.get("crv") == "Ed25519":
            fields = {k: raw[k] for k in ("kty", "crv", "x", "kid", "use", "alg") if k in raw}
            if "kid" not in fields and isinstance(fields.get("x"), str):
                fields["kid"] = thumbprint(fields["x"])
            candidate = Jwk.model_validate(fields)
            candidate.public_key()
            keys.append(candidate)
    return Jwks(keys=tuple(keys[:16]))
