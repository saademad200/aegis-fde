# ADR-011: Per-Tenant Webhook Keys Derived From a Master Key

- **Status:** Accepted (supersedes the single shared webhook secret)
- **Date:** 2026-12-08

## Context
Until now one `AEGIS_WEBHOOK_SECRET` authenticated every request, and the tenant came from
the request body. Anyone holding that secret could therefore enqueue work and read runs for
**every** organization. That is the top API2 (broken authentication) gap in the threat model.

The schema had a `webhook_secret_hash` column, but it could never help. HMAC verification
needs the secret itself, and a hash of the secret cannot recompute an HMAC. Per-tenant
secrets need either encrypted storage or a different construction.

Constraints:
- No new paid service: no KMS and no Vault (ADR-006).
- No new heavy dependency in the web runtime (250 MB ceiling).
- A database dump alone must not let an attacker forge requests.

## Decision
- **Derive, don't store.** Each tenant's key is computed on demand:

  `tenant_key = "whsec_" + hex(HMAC-SHA256(master_key, "aegis/webhook-key/v1" | org_uuid | version))`

  HMAC keyed with a high-entropy secret is a PRF, so keys for different tenants or versions
  are independent. Knowing one tenant's key reveals nothing about another's or about the
  master key. `AEGIS_WEBHOOK_MASTER_KEY` (32+ characters, required in production) replaces
  `AEGIS_WEBHOOK_SECRET`. Tenants only ever receive their derived `whsec_...` key.
- **The database holds versions, not secrets.** Migration 004 adds `webhook_key_version`,
  `webhook_prev_key_version` and `webhook_prev_key_expires_at` to `organizations`, guarded by
  a CHECK constraint, and drops the misleading `webhook_secret_hash`.
- **Rotation with grace.** `rotate_webhook_key(org, grace)` bumps the version and keeps the
  previous one valid for `grace` (default 24 hours, at most 30 days). It is
  `SECURITY INVOKER`, with EXECUTE revoked from PUBLIC and explicitly from the app and
  PostgREST roles (Supabase default privileges would otherwise grant it). The app role has only SELECT on
  `organizations`, so the application can never rotate or rewrite keys, even if compromised.
  Operators run `scripts/tenant_key.py rotate`.
- **The tenant is named, then proven.** Clients send `X-Aegis-Organization: <uuid>`. The
  server checks, in order:
  1. all three auth headers are present and the organization is a UUID;
  2. the timestamp is inside the 300 s window;
  3. the tenant's key state is looked up;
  4. the HMAC is checked against every accepted version, with `compare_digest` and no
     early exit.

  The body's `organization_id` must then equal the authenticated tenant (403 otherwise). For
  `GET /api/v1/runs/{id}`, the tenant is the signed `organization_id` query parameter.
- **No existence oracle.** Stale timestamps are rejected before the lookup. An unknown
  organization still pays for a full verification against a key nobody holds, and gets the
  same 401 body as a bad signature.
- **Lookups are cached.** A `CachedTenantKeyRegistry` decorator (TTL 30 s, LRU at 10,000
  entries) wraps the Postgres registry. It caches misses as well as hits, so a flood of random
  organization ids costs one query per id per TTL. A rotation, or a newly registered tenant,
  becomes visible within the TTL; the grace window absorbs the rotation case. `organizations` is the tenant registry and has no RLS, so
  the lookup is a documented exception like `list_tenant_ids`: authentication must resolve
  the tenant before a tenant transaction can exist.
- **Memory mode** auto-provisions version 1 for any organization, which keeps local demos
  zero-setup. Every tenant still has its own derived key. Postgres mode accepts only
  registered organizations.

## Alternatives Considered
- **Encrypted per-tenant secrets** (AES-GCM under a master key, stored in `organizations`).
  This adds a crypto dependency and a key-wrapping scheme, and a leaked master key plus a
  dump still exposes everything. Derivation gives the same blast radius with nothing stored.
- **Asymmetric request signing** (each tenant holds an Ed25519 private key; the server
  stores only public keys). Strongest option: even a full server compromise cannot forge
  tenant requests. Rejected for now because it makes integration harder for webhook senders,
  which overwhelmingly support HMAC only. It is the exit strategy below.
- **OAuth2 client credentials / JWT.** Needs an authorization server, which goes against
  ADR-006, and is a poor fit for webhook senders.
- **Keep the tenant in the body only.** The body is parsed after authentication, so the
  tenant must arrive in a header to choose the key before any untrusted parsing (ADR-007).

## Tradeoffs
- **Pros:** One tenant's leaked key no longer exposes every other tenant. Rotation is a
  database update with zero downtime. Nothing secret is at rest in Postgres. There is no new
  dependency and no new service.
- **Cons:** The master key is still a single point of compromise: whoever holds it can
  derive every tenant key, so it belongs in the host's secret store and nowhere else.
  Rotating the master key forces every tenant onto a new key at once (there is no
  per-tenant grace for that). Authentication adds one cached registry lookup per request.

## Exit Strategy
- If the master key needs to rotate without a flag day, add `webhook_key_epoch` to
  `organizations` and keep the previous master available for one grace window.
- If a tenant needs non-repudiation, or the threat model must survive a server compromise,
  add Ed25519 request signing as a second scheme per tenant, keyed by
  `organizations.signing_scheme`.
