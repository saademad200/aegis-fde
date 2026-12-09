"""Live countdowns and state deltas computed from a stored dossier, with no I/O (ADR-014).

A stored dossier fixes every clock's basis and deadline, so the state at any instant is a
pure function of time. `countdown_report(dossier, since=..., now=...)` therefore needs no
feeds and no cursor, and two calls with the same arguments always agree.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Final

from pydantic import BaseModel, ConfigDict

from aegis.domain.compliance.clock import ClockState, humanize, seconds_remaining, state_at
from aegis.domain.compliance.dossier import ComplianceDossier
from aegis.domain.errors import ComplianceInputError

URGENCY_ORDER: Final = (
    ClockState.OVERDUE,
    ClockState.DUE_SOON,
    ClockState.UPCOMING,
    ClockState.ON_TRACK,
    ClockState.CLOCK_NOT_STARTED,
    ClockState.MET_LATE,
    ClockState.MET,
)
_RANK: Final = {state: rank for rank, state in enumerate(URGENCY_ORDER)}


class ClockRow(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    finding_id: str
    component_purl: str
    component_name: str
    advisory_id: str
    summary: str
    severity: str
    cvss_score: float | None
    kev: bool
    fixed_versions: tuple[str, ...]
    tier_id: str
    rule_ref: str
    force: str
    deadline_at: datetime | None
    completed_at: datetime | None
    state: ClockState
    seconds_remaining: int | None
    countdown: str
    presumptions: tuple[str, ...]
    note: str | None


class ClockDelta(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    finding_id: str
    tier_id: str
    advisory_id: str
    component_purl: str
    # None: the clock was added, or its timing revised, after `since` (say by a re-check that
    # saw a new KEV listing), so its state then is not comparable.
    previous: ClockState | None
    current: ClockState


class CountdownReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    watchlist_id: str
    framework: str
    dossier_sha256: str
    generated_at: datetime
    since: datetime
    as_of: datetime
    counts: dict[str, int]
    clocks: tuple[ClockRow, ...]
    deltas: tuple[ClockDelta, ...]


def clock_rows(dossier: ComplianceDossier, at: datetime) -> list[ClockRow]:
    rows: list[ClockRow] = []
    for finding in dossier.findings:
        advisory = finding.advisory
        for clock in finding.clocks:
            remaining = seconds_remaining(clock, at)
            rows.append(
                ClockRow(
                    finding_id=finding.finding_id,
                    component_purl=finding.component_purl,
                    component_name=finding.component.name,
                    advisory_id=advisory.advisory_id,
                    summary=advisory.summary,
                    severity=advisory.severity.value,
                    cvss_score=advisory.cvss_score,
                    kev=advisory.kev is not None,
                    fixed_versions=advisory.fixed_versions,
                    tier_id=clock.tier_id,
                    rule_ref=clock.rule_ref,
                    force=clock.force.value,
                    deadline_at=clock.deadline_at,
                    completed_at=clock.completed_at,
                    state=state_at(clock, at),
                    seconds_remaining=remaining,
                    countdown=humanize(remaining),
                    presumptions=clock.presumptions,
                    note=clock.note,
                )
            )
    rows.sort(
        key=lambda r: (
            _RANK[r.state],
            r.deadline_at.isoformat() if r.deadline_at else "9999",
            r.finding_id,
            r.tier_id,
        )
    )
    return rows


def state_counts(rows: list[ClockRow]) -> dict[str, int]:
    counted = Counter(row.state.value for row in rows)
    return {state.value: counted.get(state.value, 0) for state in URGENCY_ORDER}


def countdown_report(
    dossier: ComplianceDossier,
    dossier_sha256: str,
    *,
    since: datetime | None,
    now: datetime,
) -> CountdownReport:
    since = since or dossier.generated_at
    if since > now:
        raise ComplianceInputError("since must not be in the future")
    rows = clock_rows(dossier, now)
    deltas: list[ClockDelta] = []
    for finding in dossier.findings:
        for clock in finding.clocks:
            revised = clock.revised_at is not None and clock.revised_at > since
            before = None if revised else state_at(clock, since)
            after = state_at(clock, now)
            if before is not after:
                deltas.append(
                    ClockDelta(
                        finding_id=finding.finding_id,
                        tier_id=clock.tier_id,
                        advisory_id=finding.advisory.advisory_id,
                        component_purl=finding.component_purl,
                        previous=before,
                        current=after,
                    )
                )
    deltas.sort(key=lambda d: (_RANK[d.current], d.finding_id, d.tier_id))
    return CountdownReport(
        watchlist_id=dossier.watchlist_id,
        framework=dossier.profile.framework.value,
        dossier_sha256=dossier_sha256,
        generated_at=dossier.generated_at,
        since=since,
        as_of=now,
        counts=state_counts(rows),
        clocks=tuple(rows),
        deltas=tuple(deltas),
    )
