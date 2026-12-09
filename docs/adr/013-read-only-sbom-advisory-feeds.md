# ADR-013: Read-Only SBOM and Public Advisory Feeds for Compliance Evidence

- **Status:** Accepted
- **Date:** 2026-12-09

## Context
Product teams must now show regulators how quickly they handle vulnerabilities in what they
ship. Three regimes apply:

- EU Cyber Resilience Act Article 14 reporting, applicable since 11 September 2026;
- FedRAMP Consolidated Rules 2026 (CR26) Vulnerability Detection and Response, mandatory
  since 7 December 2026;
- FDA postmarket cybersecurity guidance for medical devices.

Each regime needs the same raw material: what components are in the product, which known
vulnerabilities affect them, and whether those vulnerabilities are being exploited.

There are two ways to get that material. One is to scan or probe the running product. That
is active security testing: it needs authorization per target, it carries legal and safety
risk, and it makes Aegis a security-testing tool rather than an evidence tool. The other is
to read what the product team declares (its SBOM) and cross-reference public advisory data.

## Decision
- **Inputs are declared or public, never probed.** The only inputs are:
  - an SBOM the tenant uploads (CycloneDX 1.2–1.6 JSON, or SPDX 2.2/2.3 JSON);
  - OSV.dev (`api.osv.dev`, which aggregates GitHub advisories, PyPA, Go, RustSec and
    others);
  - the CISA Known Exploited Vulnerabilities catalog (`www.cisa.gov`).

  No code path sends traffic to a tenant's systems, scans, fuzzes or generates exploit code.
- **Two-host allowlist, enforced in the adapter.** `OsvKevAdvisoryFeed` refuses any URL
  whose host is not `api.osv.dev` or `www.cisa.gov`, after `validate_outbound_url` (HTTPS
  only, no private or metadata IPs). Redirects are never followed. Bodies are size-capped
  while streaming. Advisory ids taken from OSV responses are pattern-checked before they
  are placed in a URL path. Hosts are constants, so no DNS pinning is needed; a test asserts
  that no other host is ever contacted.
- **NVD is linked, not queried.** OSV already carries GitHub advisories and CVE aliases. NVD's
  unauthenticated API allows 5 requests per 30 s, which cannot serve a 500-component SBOM.
  Dossiers link to `nvd.nist.gov` and `osv.dev` pages as citations. Those pages are never
  fetched.
- **Fail closed.** If OSV or KEV cannot be read, the compile request fails with 503. A
  dossier saying "no findings" because a feed was down would be false evidence. A KEV
  catalog up to 24 h old may be served when CISA is unreachable; the dossier records it as
  stale, with its `catalogVersion`.
- **"Actively exploited" means KEV-listed or operator-recorded.** CRA Article 14 obligations
  attach to *actively exploited* vulnerabilities, and the KEV catalog is the public, citable
  signal for that. An operator who knows of exploitation that KEV does not list records
  `actively_exploited: true` on the finding's evaluation, optionally with
  `exploitation_known_at`. That starts the same clocks, from that moment (ADR-014).
  `false` never removes a KEV listing. Every dossier states this rule in its methodology
  section. Exploitation that is neither public nor recorded cannot be seen by this engine.
- **SBOM boundary models ignore unknown fields.** SBOMs are third-party standard documents
  with hundreds of optional fields. They are parsed with `extra="ignore"`, which is a
  deliberate exception to the `extra="forbid"` rule. Two things contain it: the parser reads
  only `name`, `version`, `purl` and `bom-ref`/`SPDXID`, and the SHA-256 of the exact
  uploaded text is recorded, so the dossier is bound to the document it was computed from.
  Aegis's own request and dossier models keep `extra="forbid"`.
- **Untrusted text is escaped and never reaches an LLM.** Advisory summaries come from third
  parties. Jinja autoescapes them in the console. The Markdown export escapes HTML and table
  metacharacters. No LLM sees them, so the `<untrusted_data>` wrapping used for RAG does not
  apply.

## Alternatives Considered
- **Active scanning or fetching the tenant's own SBOM URL.** Rejected. Both send traffic to
  tenant infrastructure, which is a probing and SSRF vector. The SBOM is a request body.
- **Local mirror of the OSV database.** Rejected for now. The full dump is several GB, and
  the database budget is 400 MB.
- **Serve "no findings" when a feed is down.** Rejected (see fail closed).

## Tradeoffs
- **Pros:**
  - no authorization is needed per target;
  - the reachable hosts can be listed exhaustively;
  - every finding cites a public record;
  - memory stays small: about 1,800 KEV entries, plus an LRU cache of OSV records.
- **Cons:**
  - coverage is only as good as the SBOM, and components without a versioned purl cannot be
    matched (the gap checklist reports purl coverage);
  - KEV under-reports exploitation, and the methodology section says so.

## Exit Strategy
Signed SBOM attestations (in-toto/SLSA) or a VEX input could later narrow findings to what is
actually reachable. Both remain read-only inputs.
