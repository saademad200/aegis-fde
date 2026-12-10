# ADR-014: Deterministic Regulatory SLA Clocks: Profiles as Data, UTC-Only, Detection Never Later

- **Status:** Accepted
- **Date:** 2026-12-09

## Context
For each vulnerable component, the compliance dossier states which regulatory clock is
running, when it started, and when it ends. An auditor may recompute those numbers months
later. Three requirements follow:

- **Reproducible:** the same inputs give byte-identical output, independent of server clock
  or timezone.
- **Honest about authority:** the deadlines are legal facts that Aegis applies but cannot
  certify.
- **Tamper-evident:** no one can quietly move a clock's start to extend a deadline.

## Decision
- **Profiles are data with sources.** A `FrameworkProfile` is a frozen list of `SlaTier`
  rows. Each row carries:
  - its rule reference and force (`MUST`, `SHOULD` or `GUIDANCE`);
  - when it applies and what starts its clock;
  - its window;
  - a citation URL and a source version;
  - `verified: false`.

  The engine applies whatever the profile says. Every dossier embeds the full profile it
  applied, so a later rule change cannot rewrite history.

  Aegis never sets `verified` to true. Only the deploying organization's compliance owner
  can confirm a tier against its source.

  The default profiles were checked against primary or official sources on 2026-12-09:

| Profile | Tier | Window | Clock starts | Source |
|---|---|---|---|---|
| `EU_CRA_ART14` (actively exploited: KEV-listed or operator-recorded) | early warning, Art. 14(2)(a) | 24 h | awareness: detection, or later once exploitation is known | Commission CRA reporting page; Reg. (EU) 2024/2847 |
| | notification, Art. 14(2)(b) | 72 h | awareness | same |
| | final report, Art. 14(2)(c) | 14 d | corrective measure available, not before awareness | same |
| `FEDRAMP_CR26_VDR` class b/c/d | evaluate, VER-TFR-EVU | 7 d / 5 d / 2 d | detection | `FedRAMP/rules` CR26.v33 (2026-12-03) |
| | mitigate or remediate, VDR-TFR-PVR | PAIN × reachability × exploitability table | evaluation | same |
| | KEV due date, VDR-TFR-KEV | catalog `dueDate` | (absolute) | same + CISA KEV |
| | accepted-vulnerability threshold, VER-TFR-MAV | 192 d | evaluation | same |
| `MEDTECH_POSTMARKET` (uncontrolled risk) | customer communication | 30 d | learning of the vulnerability | FDA guidance, Dec 2016 (nonbinding) |
| | deployable fix distributed | 60 d | learning of the vulnerability | same |

  Notes on these defaults:
  - **FedRAMP CR26 dropped the CVSS-based 30/90/180-day windows.** Its timeframes depend on
    the provider's *evaluation*: potential agency impact (PAIN), internet reachability and
    likely exploitability. Those are operator inputs. Until a finding is evaluated, only its
    evaluation clock runs.
  - **PAIN 0 and 1 have no timeframe.** They fall under routine operations (VDR-TFR-RMN).
  - **FedRAMP class a is not offered.** It sets no numeric timeframes.
  - **An obligation that exists only because of active exploitation starts when the
    exploitation became known, never earlier.** A component detected in January and added to
    KEV in April owes its 24-hour early warning from April. The clock records this as basis
    `exploitation_known`, with the source in its presumptions.
    - A KEV listing counts from 00:00 UTC on its `dateAdded`. KEV publishes a date, not a
      time, so this is the earliest moment the listing can have been public.
    - An operator's `actively_exploited` counts from `exploitation_known_at`, or from first
      detection when that is absent (the stricter reading).
    - The same rule applies to FDA clocks presumed only from exploitation. HIGH and CRITICAL
      severity presume an uncontrolled risk from detection.
- **One pure state machine.** A clock's state at instant `t` is a function of
  `(basis_at, deadline_at, completed_at, t)` and nothing else:
  - `CLOCK_NOT_STARTED` if the basis event is unknown, or is after `t`;
  - otherwise `MET` or `MET_LATE` if completed by `t`;
  - otherwise `OVERDUE`, `DUE_SOON` (≤ 72 h left), `UPCOMING` (≤ 14 d left) or `ON_TRACK`.

  The time is injected. Because state is pure in `t`, the countdown API computes "what
  changed since my last check" statelessly: it compares the state at `since` with the state
  at `now`, so it needs no stored cursor and two calls with the same arguments always agree.

  Time is not the only thing that changes a clock. A re-check (ADR-015) can add one, for
  example when CISA lists a CVE, and a new evaluation can move one. Such a clock's state at
  `since` was never reported, so comparing it would hide the change. Each clock therefore
  carries `revised_at`, the moment its basis, deadline or completion last changed. It is
  dated when the dossier is built, by comparing with the previous dossier. A clock revised
  after `since` is reported with `previous: null`. The countdown remains a pure function of
  one stored dossier.
- **UTC only, aware only.** Every operator timestamp is a timezone-aware datetime, converted
  to UTC at the boundary; a naive datetime is rejected with 422. A timestamp in the future
  is rejected. A KEV `dueDate`, a calendar day, ends at 23:59:59 UTC. Remaining time is whole
  seconds.
- **Detection may only move earlier.** The ledger stores `first_detected_at` per
  (tenant, watchlist, finding). A recompile never moves it. An operator may backdate it,
  because they knew earlier, but never postdate it. Three layers enforce this:
  - the domain merge, which takes the minimum;
  - the `ON CONFLICT ... LEAST()` upsert;
  - a `BEFORE UPDATE` trigger that raises if the value would increase, so even a direct
    UPDATE by the application role cannot extend a deadline.
- **Evidence is hashed and logged append-only.** A dossier is serialized once, canonically
  (sorted keys, no whitespace, UTF-8), and those exact bytes are stored and exported as
  `dossier.json`. Its SHA-256 is written to `compliance_dossier_log`, which is append-only
  (UPDATE, DELETE and TRUNCATE are rejected by trigger and by grants). The ZIP export is
  byte-deterministic and ships a `SHA256SUMS` file, so `sha256sum -c` verifies it offline.
- **Applicability can be presumed, and presumptions are shown.** Some inputs may be
  missing:
  - FedRAMP reachability or exploitability: the engine presumes the shortest column, LEV +
    IRV.
  - The FDA uncontrolled-risk determination: the engine presumes it for KEV-listed,
    operator-recorded actively exploited, or HIGH/CRITICAL findings, and only then.

  Each presumption is recorded on the clock, so a reader can tell inference from operator
  input.

## Alternatives Considered
- **Hardcode the windows in the state machine.** Rejected. That hides legal facts in code.
  The widely quoted CVSS-based FedRAMP windows (30/90/180 days) turned out to be outdated
  for CR26, which is exactly the failure this prevents.
- **Business-day calendars.** Rejected. CRA, CR26 and FDA all state elapsed hours or calendar
  days.
- **Store a "last checked" cursor for deltas.** Rejected. It makes a GET mutate state, and two
  concurrent checks would disagree.

## Tradeoffs
- **Pros:**
  - audit numbers are reproducible to the second;
  - every threshold is visible and cited to its source, with the date that source was checked;
  - a deadline cannot be pushed later by a resubmission: operator input merges, it does not
    replace, so a basis instant only ever moves earlier (ADR-016);
  - the delta API is stateless, and still reports clocks that inputs, not time, changed.
- **Cons:**
  - thresholds are fixed profile data, not per-tenant overridable; changing one is a code
    change with a golden-test diff, which is the point — an audit threshold should not be a
    settings toggle;
  - FedRAMP deadlines need operator evaluations, so an unevaluated SBOM shows evaluation
    clocks only, which is accurate;
  - default thresholds still need a human to confirm them before an audit relies on them;
  - a clock that disappears, because its component left the SBOM or its advisory was
    withdrawn, appears in no delta; the finding itself is now surfaced in the dossier's
    withdrawn section rather than vanishing silently (ADR-016).

## Exit Strategy
New regimes are new profiles: data plus a citation. A new kind of window would add one value
to the `WindowKind` enum and one branch in `compute_clocks`.
