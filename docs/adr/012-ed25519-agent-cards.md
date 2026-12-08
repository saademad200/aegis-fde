# ADR-012: Ed25519-Signed A2A Agent Cards, Verified Against the Domain's JWKS

- **Status:** Accepted (supersedes HMAC-signed cards from ADR-007)
- **Date:** 2026-12-08

## Context
The agent card at `/.well-known/agent-card.json` was signed with HMAC-SHA256 under a shared
secret. A symmetric signature only works between parties who already share that secret, and
anyone who can verify can also forge. That makes it useless for its actual purpose:
letting an agent in *another* organization decide whether to trust a delegation.

Requirements:
- **Asymmetric:** partners verify with a public key and cannot sign.
- **Standard:** use the format the A2A protocol uses for card signatures, so cards
  interoperate.
- **Rotatable:** keys can change without breaking partners.
- **$0, light:** no KMS, and no heavy dependency (250 MB ceiling).

## Decision
- **Format (A2A v1.0 style).** The card carries `signatures`, a list of detached-payload JWS
  entries (`protected`, `signature`; RFC 7515 Appendix F). The payload is the RFC 8785 (JCS)
  canonical form of the card **without** the `signatures` member. One card can carry up to
  4 signatures, which allows overlap during rotation.
- **Algorithm.** `EdDSA` over Ed25519 (RFC 8037) only. There is no `none`, no HS*, and no
  negotiation, so algorithm-confusion attacks have nothing to confuse. Headers with `crit`
  are rejected.
- **Timing safety.** `Ed25519PublicKey.verify` checks a signature without comparing any
  secret-dependent value, so `hmac.compare_digest` has nothing to protect here. It remains
  mandatory for every MAC comparison: webhook signatures and idempotency replay hashes.
- **Key ids.** Each `kid` is the RFC 7638 JWK thumbprint, so a key id is derived from the key
  and cannot be reused for a different key.
- **Publication.** `/.well-known/jwks.json` serves the current public key plus any retired
  ones (`application/jwk-set+json`, `max-age=300`). The card is signed once at startup and
  served from memory, so serving it costs no cryptography.
- **Identity binding, the important part.** A valid signature proves the card is
  unchanged; it does not prove who signed it. Verifiers therefore fetch keys **only** from
  `https://{card.organization_domain}/.well-known/jwks.json`, never from the card's
  `jwks_uri` or the JWS `jku` header. Both are attacker-controlled and are kept for
  information only. The binding to the domain comes from TLS.
- **Remote key fetching** (`HttpJwksClient`) fails closed:
  - HTTPS only; the SSRF guard resolves DNS (off the event loop) and rejects private,
    loopback, link-local and metadata addresses;
  - redirects are never followed (a redirect would move trust to another host);
  - a 5 s timeout and a 64 KB body cap;
  - non-Ed25519 keys are dropped, not trusted;
  - results are cached per domain for 300 s (failures for 30 s, LRU at 1,000 domains).
- **Keys and configuration.** `AEGIS_A2A_SIGNING_KEY` is a base64url 32-byte seed, made by
  `scripts/a2a_keygen.py`. Production refuses to start without a real key. Local
  development uses a fixed, publicly known dev seed, so cards verify across restarts.
  Malformed keys fail at startup, not at the first request.
- **Rotation.** Deploy the new key and list the old public `x` in
  `AEGIS_A2A_RETIRED_PUBLIC_KEYS`. Partners' cached JWKS still verify old cards until their
  cache expires (at least 300 s). Then remove the retired key.

## Alternatives Considered
- **Keep HMAC, distribute the secret to partners.** Every partner could then forge cards for
  us and for each other. Rejected.
- **PyJWT or joserfc.** Mature, but they support many algorithms and options this use does
  not need, and every supported algorithm is attack surface. The JWS framing for one fixed
  algorithm is small enough to own and test against the RFC 8037 vectors.
- **ES256 (P-256 ECDSA).** Also allowed by A2A. Ed25519 is deterministic (no nonce-reuse
  failure mode), faster, and has a single encoding.
- **X.509 or mTLS-bound cards.** Stronger organizational identity, but needs a CA
  relationship with every partner. Kept as the exit path for regulated partners.

## Tradeoffs
- **Pros:**
  - Partners verify without being able to forge.
  - Standard JOSE building blocks, tested against the RFC test vectors.
  - Key rotation causes no downtime.
  - Identity is bound to the domain through TLS rather than taken from the card.
- **Cons:**
  - Adds `cryptography` (about 5 MB RSS, measured; startup RSS is 75 MB of 250 MB).
  - Trust is only as strong as the partner domain's TLS and DNS. There is a residual
    DNS-rebinding window between the SSRF check and the connection.
  - JCS support is limited to float-free values. The card has no floats, and the
    canonicalizer refuses them rather than guessing.

## Exit Strategy
- For partners that need organizational identity beyond the domain, add an `x5c` chain
  check against a pinned CA, or require mTLS on the delegation endpoint.
- If the DNS-rebinding window matters, pin the resolved IP in a custom httpx transport.
