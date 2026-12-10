# ADR-016: Trustworthy Compliance Evidence — Merge, Non-Silent Removal, and Signatures

- **Status:** Accepted
- **Date:** 2026-12-10

## Context
ADR-013 through ADR-015 build a read-only evidence compiler: SBOM → public feeds → ledger →
deterministic SLA clocks → a hashed, append-only dossier, refreshed unattended. The product's
whole claim is that a dossier is *trustworthy* — that an auditor can rely on it without
trusting the server that produced it, and that a deadline cannot quietly move. Reviewing that
claim against the code surfaced four gaps where the system was over-trusting its own inputs:

1. **Operator input replaced instead of merged.** A second evaluation for a finding overwrote
   the first. A later resubmission with a *later* detection instant, or with an obligation
   flag cleared, silently relaxed a deadline or dropped a recorded completion — the exact
   "deadlines cannot be extended silently" promise ADR-014 makes.
2. **Removing a component erased its obligations.** When a component left the SBOM (or its
   advisory was withdrawn), its clocks simply vanished from the next dossier. A still-open
   24-hour CRA obligation could be made to disappear by editing the SBOM.
3. **The dossier was hashed but not signed.** The append-only log proves a hash existed at a
   time, but anyone who could write the database could forge a dossier that still hashed into
   its own log. There was no proof of *authorship*.
4. **Recording one operator fact required re-uploading the whole SBOM**, which re-dated
   nothing but was friction that pushed operators toward the console's full recompile.

## Decision
- **Merge operator evaluations; never replace (gap 1).** `merge_evaluations` combines a stored
  evaluation with an incoming one under one rule: *an obligation can only tighten.*
  - basis instants (`detected_at`, `evaluated_at`, `exploitation_known_at`, `fix_available_at`)
    take the **earlier** of the two — a set value is never dropped, and a deadline computed
    from them only ever moves earlier;
  - obligation flags (`uncontrolled_risk`, `actively_exploited`) **latch toward True** — once
    an obligation is asserted, a later submission cannot clear it;
  - completions are **write-once per tier** — the first recorded completion instant wins, so a
    resubmission cannot un-complete an obligation;
  - assessments that carry no obligation weight (`note`, `likely_exploitable`,
    `internet_reachable`, `pain`) take the latest value, which is ordinary correction.

  The merge runs in the ledger's `plan_upserts`, so it holds for uploads, re-checks and the
  evaluation endpoint alike, and the `FindingEvaluation` validators re-run on the result.
- **Surface removed findings; never drop them silently (gap 2).** `build_dossier` compares the
  previous dossier's findings against the current ones and lists any that are gone in a new
  `withdrawn` section, each with the obligations that were still open when it was last seen.
  The methodology note and the Markdown export both call this out. Removing a component no
  longer ends an obligation — it moves the finding to "withdrawn (no longer in the SBOM or
  feeds)", where its unmet obligations stay visible. The dossier schema is versioned to
  `aegis.compliance.dossier/2`; stored `/1` dossiers still load.
- **Sign the dossier with a detached Ed25519 JWS (gap 3).** A separate signing key (its own
  base64url seed, its own `kid`, never the A2A card key) signs the dossier's exact canonical
  bytes. The signature is self-contained — it carries the public JWK and the URL where that
  key is published — so a verifier confirms the `kid` against the JWKS and then checks the
  bytes offline. Signing happens on export, over the already-stored bytes, so no migration and
  no change to the logged hash: the log remains the integrity anchor, the signature adds
  authorship. Three surfaces expose it:
  - the evidence ZIP gains a `signature.json`, and JSON/MD downloads an
    `X-Aegis-Dossier-Signature` header;
  - `GET /api/v1/compliance/signing-jwks.json` publishes the public key (no auth — a public
    key is public);
  - `GET .../dossier/verify` reports, for the stored dossier, whether its bytes still verify,
    whether its hash is in the append-only log and when it was first logged, and the signature.

  Signing is opt-in: with no key configured, dossiers are served unsigned and `verify` reports
  `signed: false` while still confirming the log. The console and API produce byte-identical
  archives.
- **Record one evaluation without re-uploading the SBOM (gap 4).**
  `POST .../watchlists/{id}/evaluations` takes a single `FindingEvaluation`, merges it into the
  ledger, and recompiles from the watchlist's **stored** source (no SBOM re-parse, so the
  document SHA-256 is unchanged). It fails closed on a feed outage like an upload, 404s for an
  unknown watchlist, and reports unmatched evaluations the same way compile does.

## Alternatives considered
- **Reject a resubmission that would relax an obligation.** Rejected. A corrected note or a
  genuinely earlier detection date is legitimate input; merging keeps the legitimate change
  and discards only the relaxation, with no error for the operator to work around.
- **Store a `last_seen_at` per finding to detect removals.** Rejected as unnecessary: the
  previous dossier is already loaded on every compile, and diffing it needs no new column or
  query. "Withdrawn" means "present in the previous dossier, absent now".
- **Sign the stored bytes at write time and store the signature.** Rejected. It would require
  a migration and re-signing history on any key rotation. Signing on read keeps one stable
  key, leaves stored bytes untouched, and lets the key rotate without rewriting the log.
- **Reuse the A2A agent-card key.** Rejected. A dossier signature and an agent-card signature
  must never be confusable; distinct keys and a distinct JWS `typ` keep them apart.

## Tradeoffs
- **Pros:**
  - the "deadlines cannot be extended silently" promise is now enforced in code, not just
    asserted in a doc;
  - a removed component's open obligations stay visible instead of vanishing;
  - a dossier is verifiable offline by anyone, independent of the server that served it;
  - operators record facts with one small signed call, not a full SBOM resubmission.
- **Cons:**
  - signing is only as trustworthy as the key's custody; an unconfigured key means unsigned
    dossiers (honestly reported), and a leaked key means forgeable signatures — key handling
    is the operator's responsibility, like any signing key;
  - "withdrawn" is computed against the immediately previous dossier, so a finding that
    appears and disappears between two compiles is caught, but the full obligation history
    lives in the append-only log, not in a single dossier;
  - the evaluation endpoint recompiles the whole watchlist, which is one feed round-trip per
    call; it shares the compile rate limit to bound that.

## Exit Strategy
Unset `AEGIS_DOSSIER_SIGNING_KEY` to return to unsigned dossiers; nothing else depends on it.
The merge and withdrawn-section behaviour are not configurable — they are correctness, not
policy — but both are pure functions covered by golden tests, so a change is a visible diff.
