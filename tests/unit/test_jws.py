from __future__ import annotations

import json

import pytest

from aegis.domain.errors import SecurityViolationError
from aegis.security.jws import (
    Ed25519Signer,
    Jwks,
    b64url_decode,
    b64url_encode,
    build_jwks,
    canonical_json,
    jwk_from_x,
    jwks_from_json,
    sign_detached,
    thumbprint,
    verify_detached,
)

# RFC 8037 Appendix A test vectors.
RFC_D = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"
RFC_X = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
RFC_THUMBPRINT = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
RFC_SIGNING_INPUT = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc"
RFC_SIGNATURE = (
    "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg"
)


@pytest.fixture
def signer() -> Ed25519Signer:
    return Ed25519Signer.from_b64url_seed(RFC_D)


def test_rfc8037_public_key_and_thumbprint(signer: Ed25519Signer) -> None:
    assert signer.jwk.x == RFC_X
    assert signer.kid == thumbprint(RFC_X) == RFC_THUMBPRINT


def test_rfc8037_signature_is_reproduced(signer: Ed25519Signer) -> None:
    signature = signer.private_key.sign(RFC_SIGNING_INPUT.encode("ascii"))
    assert b64url_encode(signature) == RFC_SIGNATURE


def test_detached_round_trip_and_header(signer: Ed25519Signer) -> None:
    jwks = build_jwks(signer.jwk)
    protected, signature = sign_detached(b"payload", signer, extra_header={"jku": "https://x"})
    header = verify_detached(b"payload", protected, signature, jwks)
    assert header == {"alg": "EdDSA", "kid": RFC_THUMBPRINT, "jku": "https://x"}


def test_tampered_payload_or_signature_is_rejected(signer: Ed25519Signer) -> None:
    jwks = build_jwks(signer.jwk)
    protected, signature = sign_detached(b"payload", signer)
    with pytest.raises(SecurityViolationError, match="Invalid JWS signature"):
        verify_detached(b"payload!", protected, signature, jwks)
    flipped = ("A" if signature[0] != "A" else "B") + signature[1:]
    with pytest.raises(SecurityViolationError):
        verify_detached(b"payload", protected, flipped, jwks)


def test_unknown_key_is_rejected(signer: Ed25519Signer) -> None:
    other = Ed25519Signer.from_seed(bytes(32))
    protected, signature = sign_detached(b"payload", other)
    with pytest.raises(SecurityViolationError, match="key id"):
        verify_detached(b"payload", protected, signature, build_jwks(signer.jwk))


def _header(**fields: object) -> str:
    return b64url_encode(json.dumps(fields).encode())


@pytest.mark.parametrize(
    ("header", "match"),
    [
        (_header(alg="none", kid=RFC_THUMBPRINT), "algorithm"),
        (_header(alg="HS256", kid=RFC_THUMBPRINT), "algorithm"),
        (_header(alg="EdDSA", kid=RFC_THUMBPRINT, crit=["exp"]), "critical"),
        (_header(alg="EdDSA"), "key id"),
        (b64url_encode(b"[1,2]"), "Malformed"),
        (b64url_encode(b"\xff\xfe"), "Malformed"),
        ("not base64!", "Malformed"),
    ],
)
def test_hostile_headers_are_rejected(signer: Ed25519Signer, header: str, match: str) -> None:
    _, signature = sign_detached(b"payload", signer)
    with pytest.raises(SecurityViolationError, match=match):
        verify_detached(b"payload", header, signature, build_jwks(signer.jwk))


def test_required_header_values_are_enforced(signer: Ed25519Signer) -> None:
    protected, signature = sign_detached(b"p", signer, extra_header={"typ": "a"})
    with pytest.raises(SecurityViolationError, match="typ"):
        verify_detached(
            b"p", protected, signature, build_jwks(signer.jwk), required_header={"typ": "b"}
        )


def test_canonical_json_follows_jcs_for_supported_types() -> None:
    value = {"b": [1, True, None], "a": "é\n", "c": {"z": 1, "y": "x"}}
    assert canonical_json(value) == '{"a":"é\\n","b":[1,true,null],"c":{"y":"x","z":1}}'.encode()


@pytest.mark.parametrize("bad", [{"x": 1.5}, {1: "x"}, {"x": b"bytes"}])
def test_canonical_json_rejects_unsupported_values(bad: object) -> None:
    with pytest.raises(ValueError):
        canonical_json(bad)


def test_canonical_json_rejects_deep_nesting() -> None:
    deep: object = "leaf"
    for _ in range(40):
        deep = [deep]
    with pytest.raises(ValueError, match="deeply"):
        canonical_json(deep)


def test_base64url_rejects_padding_and_foreign_alphabet() -> None:
    assert b64url_decode(b64url_encode(b"\xfb\xff")) == b"\xfb\xff"
    for bad in ("", "ab==", "a+b/", "abcde"):
        with pytest.raises(SecurityViolationError):
            b64url_decode(bad)


def test_jwks_parsing_keeps_only_valid_ed25519_keys() -> None:
    data = {
        "keys": [
            {"kty": "RSA", "n": "...", "e": "AQAB", "kid": "rsa"},
            {"kty": "OKP", "crv": "X25519", "x": RFC_X, "kid": "ecdh"},
            {"kty": "OKP", "crv": "Ed25519", "x": RFC_X},
        ]
    }
    jwks = jwks_from_json(data)
    assert [key.kid for key in jwks.keys] == [RFC_THUMBPRINT]


def test_invalid_public_keys_are_rejected() -> None:
    with pytest.raises(SecurityViolationError, match="base64url"):
        jwk_from_x("!" * 43)  # right length, foreign alphabet
    with pytest.raises(ValueError):
        jwk_from_x(RFC_X[:-1])  # 42 chars: not a 32-byte key
    assert jwk_from_x(RFC_X).kid == RFC_THUMBPRINT


def test_build_jwks_deduplicates_and_puts_current_first(signer: Ed25519Signer) -> None:
    other = Ed25519Signer.from_seed(bytes(range(32)))
    jwks = build_jwks(signer.jwk, [other.jwk, signer.jwk, other.jwk])
    assert [key.kid for key in jwks.keys] == [signer.kid, other.kid]
    assert isinstance(jwks, Jwks) and jwks.find("missing") is None


def test_seed_must_be_32_bytes() -> None:
    with pytest.raises(ValueError, match="32"):
        Ed25519Signer.from_seed(b"short")
    with pytest.raises(ValueError, match="base64url"):
        Ed25519Signer.from_b64url_seed("!!!")
