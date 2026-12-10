# ADR-015: Unattended Watchlist Re-checks Against Fresh Public Feeds

- **Status:** Accepted
- **Date:** 2026-12-09

## Context
A dossier is accurate on the day it is compiled. Two kinds of public news can make it wrong
later:

- an advisory is published for a component the SBOM already declares;
- CISA adds a CVE to KEV.

The second starts a 24-hour CRA Article 14 clock (ADR-014). Until now a tenant learned of it
only by uploading the same SBOM again, which a CI pipeline does only when it builds. A
24-hour obligation cannot wait for the next release.

The fix must stay inside the boundary set by ADR-013. Its only inputs are what the tenant
submitted plus the same two public feeds. It reads nothing new, and scans or probes nothing.

## Decision
- **Keep the source next to the dossier.** An upload stores three things on its watchlist row
  (migration 006):
  - the parsed SBOM (components and the original document's SHA-256), not the uploaded bytes;
  - the framework and FedRAMP class;
  - the evidence attestations.

  Operator evaluations already live in the finding ledger and carry forward on their own.
  Rows written before migration 006 have no source and are never re-checked. Their next
  upload fills it in.
- **Re-check what is due, in the background.** A watchlist is due once its latest dossier is
  older than `AEGIS_COMPLIANCE_REFRESH_INTERVAL_S` (default 6 h, minimum 15 min, 0 turns
  re-checks off). The worker process runs a second task beside the outbox worker, so slow
  feeds never delay triage. Every 5 minutes that task looks for due watchlists. A re-check
  replays the stored source through the same compile path as an upload: feeds first, then
  the ledger, then a new dossier. It is hashed and logged with `origin = 'refresh'`.
- **Pace it.** One pass re-checks at most `AEGIS_COMPLIANCE_REFRESH_BATCH` watchlists (default
  10), and at most 3 from any one tenant. Each pass starts from a different tenant. The OSV
  record cache (keyed by id and `modified`) and the 1-hour KEV cache absorb repeats.
- **Fail closed, then wait.** A feed outage ends the pass. Every other watchlist would fail
  the same way, and the fail-closed compile has written nothing. A stored source that this
  code no longer accepts, such as an evidence id since retired, is logged and skipped. That
  watchlist waits for an upload.
- **Uploads win.** Each upload bumps the row's `inputs_revision`. A re-check saves only if the
  revision it read is still current and its dossier is not older than the stored one. A
  slow re-check therefore cannot replace a newer SBOM's dossier with one built from the old
  SBOM.
- **Changes reach pollers.** A re-check can add a clock whose basis is in the past: a KEV
  listing counts from its `dateAdded`. Each clock carries `revised_at`, so the countdown
  reports it as new even to a poller whose `since` is later than that basis (ADR-014).

The longest a new KEV listing can go unseen is the re-check interval plus the KEV cache TTL:
about 7 hours by default. The CRA clock still counts from the listing date. A slow re-check
shortens the time left to act. It never extends the deadline.

## Alternatives Considered
- **Ask tenants to re-upload on a schedule.** Rejected. It pushes the obligation's
  timeliness onto every customer's cron, and a missed run is invisible.
- **Store the raw SBOM.** Rejected. It is up to 4 MiB, against a 400 MB database budget,
  while the parsed components are a small fraction of that and are all a re-check reads.
- **Subscribe to feed changes.** Neither OSV nor KEV offers push notifications. Polling one
  KEV catalog per hour and querying OSV per watchlist is what their public APIs support.
- **A separate scheduler service.** Rejected. ADR-001 runs one process on a free tier. The
  re-check is one more asyncio task with the same failure isolation as the outbox worker.

## Tradeoffs
- **Pros:**
  - new exploitation reaches the dossier and the countdown API within hours, unattended;
  - every re-check leaves a hash in the append-only log, which is evidence of continuous
    monitoring in its own right;
  - no new inputs, hosts or permissions.
- **Cons:**
  - each re-check is an OSV query, so cadence trades freshness against the feeds' fair use;
  - about 200 bytes of log per re-check, plus the parsed SBOM per watchlist;
  - a watchlist whose stored source stops parsing waits silently, apart from a log line,
    until its next upload;
  - the re-check is an in-process asyncio task, so it runs only where the process is
    long-lived. On a serverless or scale-to-zero host (ADR-006 lists these as options) there
    is no background loop and dossiers advance only on upload; the console says so plainly
    ("Automatic re-checks are off") rather than implying freshness it cannot deliver. An
    external scheduler calling the evaluation and compile endpoints is the fallback there.

## Exit Strategy
Set `AEGIS_COMPLIANCE_REFRESH_INTERVAL_S=0` to return to upload-only dossiers. Nothing else
depends on re-checks. A multi-replica deployment should run them on one replica only:
re-checks are idempotent and guarded by revision, but duplicate passes waste OSV calls.
