"""Merge rules for the per-tenant finding ledger, shared by every repository adapter (ADR-014).

Detection only moves earlier. A recompile, a canonical-id change, or an operator edit can
pull `first_detected_at` back but never push it forward. A canonical-id change happens when a
GitHub advisory later gains a CVE alias. Observations therefore carry the finding ids of every
alias, and inherit the earliest detection and the merged evaluation recorded under any of
them, so a renamed advisory never restarts its clock. Evaluations merge rather than replace
(`merge_evaluations`, ADR-016): a resubmission can only tighten an obligation, never relax it.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime

from aegis.domain.compliance.clock import FindingEvaluation, merge_evaluations


@dataclass(frozen=True, slots=True)
class FindingObservation:
    finding_id: str
    component_purl: str
    advisory_id: str
    alias_finding_ids: tuple[str, ...]
    detected_hint: datetime | None
    evaluation: FindingEvaluation | None


@dataclass(frozen=True, slots=True)
class StoredFinding:
    finding_id: str
    component_purl: str
    advisory_id: str
    first_detected_at: datetime
    evaluation: FindingEvaluation | None


@dataclass(frozen=True, slots=True)
class StoredDossier:
    watchlist_id: str
    framework: str
    dossier_json: bytes
    dossier_sha256: str
    generated_at: datetime


@dataclass(frozen=True, slots=True)
class WatchlistSummary:
    watchlist_id: str
    framework: str
    dossier_sha256: str
    generated_at: datetime
    findings_total: int
    clocks_overdue: int


def related_ids(observations: Sequence[FindingObservation]) -> list[str]:
    """Every finding id a batch of observations may need to read, sorted and de-duplicated."""
    ids = {obs.finding_id for obs in observations}
    for obs in observations:
        ids.update(obs.alias_finding_ids)
    return sorted(ids)


def plan_upserts(
    observations: Sequence[FindingObservation],
    existing: Mapping[str, StoredFinding],
    now: datetime,
) -> list[StoredFinding]:
    """The rows to write, given what is already stored under each id or alias id."""
    planned: list[StoredFinding] = []
    for obs in observations:
        own = existing.get(obs.finding_id)
        related = sorted(
            (existing[fid] for fid in obs.alias_finding_ids if fid in existing),
            key=lambda row: row.finding_id,
        )
        detections = [now, *(row.first_detected_at for row in related)]
        if own is not None:
            detections.append(own.first_detected_at)
        if obs.detected_hint is not None:
            detections.append(obs.detected_hint)
        stored = own.evaluation if own is not None else None
        if stored is None:
            stored = next((row.evaluation for row in related if row.evaluation), None)
        # Merge, never replace: a resubmission can only tighten an obligation (ADR-016).
        evaluation = merge_evaluations(stored, obs.evaluation)
        planned.append(
            StoredFinding(
                finding_id=obs.finding_id,
                component_purl=obs.component_purl,
                advisory_id=obs.advisory_id,
                first_detected_at=min(detections),
                evaluation=evaluation,
            )
        )
    return planned
