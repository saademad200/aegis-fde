# Compliance evidence (optional module)

This optional module compiles read-only compliance evidence for each tenant. It sits beside
the RAG kit and shares its tenancy, auth and console, but nothing in the triage path depends
on it.

An uploaded SBOM is cross-referenced with OSV.dev and the CISA KEV catalog, and every finding
gets deterministic regulatory SLA clocks (EU CRA Article 14, FedRAMP CR26, FDA postmarket
guidance). The result is a SHA-256-hashed dossier with a gap checklist, exportable as JSON,
Markdown or a self-verifying ZIP. Stored watchlists are re-checked against the feeds every few
hours, so a CVE that CISA adds to KEV starts its clock without a new upload. Nothing is ever
scanned or probed.

![The console's Compliance tab for one watchlist: dossier metadata, SLA clock counts, a table of clocks per advisory and component, and the evidence checklist](images/console-compliance.png)

*A watchlist compiled by the offline demo app. Its advisory feed is synthetic, except
CVE-2021-44228 (Log4Shell), which is real public data.*

## Try it offline

```bash
scripts/run_demo.sh
```

The script starts the demo API (`scripts/demo_server.py`) on port 8000. The demo keeps
everything in memory and uses a fake LLM, a small synthetic OSV and KEV feed, and dossier
signing. The script compiles a signed evidence ZIP from `scripts/demo_sbom.cdx.json`, checks
the ZIP's hashes, verifies the Ed25519 signature, and stops the server.

To look around the console instead, start `uv run python scripts/demo_server.py` yourself,
compile a dossier into it with the `compile_dossier.py` command in `run_demo.sh`, and open
`http://127.0.0.1:8000/console/11111111-1111-1111-1111-111111111111/compliance` (any username,
password `demo`). The demo's secrets are public and fixed, and the production config refuses
them.

## Compile a dossier

```bash
uv run python scripts/compile_dossier.py --org 00000000-0000-4000-8000-000000000001 \
    --watchlist pump-gateway --framework EU_CRA_ART14 --sbom bom.cdx.json --out dossier.zip
unzip dossier.zip -d dossier && (cd dossier && sha256sum -c SHA256SUMS)
```

Frameworks are `EU_CRA_ART14`, `MEDTECH_POSTMARKET` and `FEDRAMP_CR26_VDR` (with
`--fedramp-class b|c|d`). The SBOM may be CycloneDX 1.2–1.6 or SPDX 2.2/2.3 JSON. Optional
`--evaluations` supplies operator inputs per finding: detection and evaluation times, PAIN,
reachability, exploitability, known active exploitation, fix availability and completed
obligations. Optional `--evidence` attests artifacts the engine cannot derive, such as a
disclosure policy.

Every deadline comes from a profile embedded in the dossier. Each tier cites its source and
ships `verified: false`: the defaults were checked against the primary sources on
2026-12-09, but your compliance owner must confirm them before an audit relies on them
([ADR-014](adr/014-deterministic-sla-clocks.md)). `scripts/feed_canary.py` checks the live
feeds against the production parsers, and runs daily in CI.

With `AEGIS_WORKER_ENABLED=true`, the server re-checks each watchlist's stored SBOM against
fresh OSV and KEV data once its dossier is older than `AEGIS_COMPLIANCE_REFRESH_INTERVAL_S`
(default 6 h; `0` turns re-checks off). A re-check never replaces a newer upload's dossier,
and each one is hashed into the log with origin `refresh`. Clocks it adds reach the
countdown API as `previous: null`, even when their basis is earlier than your `since`
([ADR-015](adr/015-unattended-watchlist-rechecks.md)). The in-process re-check runs only
where the server process is long-lived. On a serverless host, dossiers advance on upload or
on a call to the evaluation endpoint, and the console says so rather than implying freshness
it cannot deliver.

A dossier is trustworthy, not just hashed ([ADR-016](adr/016-trustworthy-compliance-evidence.md)).
Operator input **merges**: a basis instant only ever moves earlier, an asserted obligation
never clears, and a recorded completion is write-once, so a resubmission cannot quietly
extend a deadline. A component that leaves the SBOM does not erase its obligations: the
finding moves to the dossier's **withdrawn** section with its still-open clocks. With
`AEGIS_DOSSIER_SIGNING_KEY` set, each dossier carries a detached Ed25519 signature over its
exact bytes. An auditor confirms the key at `/api/v1/compliance/signing-jwks.json` and then
verifies the bytes offline, independent of this server. `.../dossier/verify` reports the same
check plus the log timestamp.

## Design

| Concern | Approach |
|---|---|
| Inputs | The tenant's declared SBOM plus public OSV and KEV data, never a scan. The feed adapter reaches exactly two hosts and fails closed (503). |
| Clocks | Pure functions of UTC time, with cited defaults shipped as `verified: false`. Detection can only move earlier (domain merge, `LEAST()` upsert, trigger). |
| Evidence | Dossiers are canonical JSON, hashed into an append-only log, and optionally signed. |

## Console

The **Compliance** tab lists each watchlist's latest dossier. A watchlist page shows its SLA
clock counts (overdue and due within 72 h are marked crimson; due within 14 days or met late,
amber; met, emerald), a filterable table of clocks, the evidence checklist, and ZIP, JSON and
Markdown exports.

## API

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/compliance/watchlists/{id}/dossiers` | Tenant HMAC over `timestamp.body` | Compile a dossier from an SBOM → `201 {dossier_sha256, summary, dossier}` |
| `POST` | `/api/v1/compliance/watchlists/{id}/evaluations` | Tenant HMAC over `timestamp.body` | Record one operator evaluation and recompile from the stored SBOM; input merges, it never relaxes an obligation ([ADR-016](adr/016-trustworthy-compliance-evidence.md)) |
| `GET` | `/api/v1/compliance/watchlists?organization_id=` | Tenant HMAC over `GET {path}?{query}` | Latest dossier per watchlist |
| `GET` | `/api/v1/compliance/watchlists/{id}/dossier?organization_id=&format=json\|md\|zip` | Tenant HMAC over `GET {path}?{query}` | The exact stored bytes (`X-Aegis-Dossier-SHA256`), Markdown, or a deterministic ZIP; signed when a key is configured (`signature.json` / `X-Aegis-Dossier-Signature`) |
| `GET` | `/api/v1/compliance/watchlists/{id}/dossier/verify?organization_id=` | Tenant HMAC over `GET {path}?{query}` | Whether the stored bytes still verify, whether (and when) their hash is in the append-only log, and the signature |
| `GET` | `/api/v1/compliance/signing-jwks.json` | — | Public key that verifies dossier signatures ([ADR-016](adr/016-trustworthy-compliance-evidence.md)) |
| `GET` | `/api/v1/compliance/watchlists/{id}/countdowns?organization_id=&since=` | Tenant HMAC over `GET {path}?{query}` | Live clock states, plus changes since `since`: state changes, and clocks added or revised (`previous: null`) |

Requests are signed the same way as the triage API (see the README). Compliance-specific
statuses:

| Status | Meaning |
|---|---|
| `413` | Body over 4 MiB (`AEGIS_COMPLIANCE_MAX_BODY_BYTES`) |
| `422` | An unusable SBOM, future-dated or naive timestamps, or unknown evidence |
| `429` | Compliance compiles have their own, tighter rate-limit bucket |
| `503` | OSV or CISA KEV unreachable: the compile fails closed and writes nothing (`Retry-After: 300`) |

## Tests

`tests/compliance` covers:

- SBOM parsing and bounds;
- CVSS v3 scores against the specification;
- the OSV and KEV merge, and schema drift;
- every clock state and framework rule;
- ledger merges across advisory renames;
- canonical and reproducible dossiers, and escaped exports;
- the feed allowlist, redirects, size caps and ETag and stale behaviour (`respx`);
- the signed API and console tab;
- unattended re-checks: pacing, tenant rotation, outages, uploads winning, and clocks dated
  by revision.

`tests/integration` adds the append-only dossier log, the never-later detection trigger, and
re-checks that never overwrite a newer upload. `tests/architecture` enforces the read-only
boundary: no model, no network outside the feed adapter, and no processes.

## Limits

- SLA defaults ship `verified: false` and must be confirmed by the deploying organization.
- "Actively exploited" means KEV-listed, or recorded by an operator as `actively_exploited`.
  KEV under-reports exploitation.
- Components without a versioned purl cannot be matched. The gap checklist reports how many
  there are.
