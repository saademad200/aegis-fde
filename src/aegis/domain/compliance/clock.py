"""Deterministic regulatory SLA clocks (ADR-014).

A clock's state at instant `t` depends only on `(basis_at, deadline_at, completed_at, t)`.
Nothing here reads the wall clock: callers pass `now`. Because state is a pure function of
time, "what changed since my last check" is just `state_at(clock, since)` versus
`state_at(clock, now)`, with no stored cursor.

Operator timestamps must be timezone-aware and are normalized to UTC at the boundary; naive
datetimes are rejected rather than guessed. Missing operator inputs never silently drop an
obligation. Either the clock waits (`CLOCK_NOT_STARTED`, with a note saying what to record),
or the engine presumes the stricter reading and records the presumption on the clock.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from datetime import UTC, datetime, time, timedelta
from enum import StrEnum
from typing import Final

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator, model_validator

from aegis.domain.compliance.advisories import ADVISORY_ID_PATTERN, Advisory
from aegis.domain.compliance.cvss import Severity
from aegis.domain.compliance.profiles import (
    Applicability,
    ClockBasis,
    Force,
    FrameworkProfile,
    SlaTier,
    WindowKind,
)
from aegis.domain.errors import ComplianceInputError

DUE_SOON_WITHIN: Final = timedelta(hours=72)
UPCOMING_WITHIN: Final = timedelta(days=14)
END_OF_DAY: Final = time(23, 59, 59, tzinfo=UTC)
TIER_ID_RE: Final = re.compile(r"^[a-z0-9_]{1,64}$")


class ClockState(StrEnum):
    CLOCK_NOT_STARTED = "CLOCK_NOT_STARTED"
    ON_TRACK = "ON_TRACK"
    UPCOMING = "UPCOMING"
    DUE_SOON = "DUE_SOON"
    OVERDUE = "OVERDUE"
    MET = "MET"
    MET_LATE = "MET_LATE"


def _to_utc(value: datetime | None) -> datetime | None:
    return value.astimezone(UTC) if value is not None else None


class FindingEvaluation(BaseModel):
    """Operator input for one finding. Every field is optional; absent means 'not yet known'."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    advisory_id: str = Field(pattern=ADVISORY_ID_PATTERN)
    component_purl: str = Field(min_length=5, max_length=2048)
    detected_at: AwareDatetime | None = None
    evaluated_at: AwareDatetime | None = None
    pain: int | None = Field(default=None, ge=0, le=5)
    likely_exploitable: bool | None = None
    internet_reachable: bool | None = None
    uncontrolled_risk: bool | None = None
    # Exploitation the operator knows of that CISA KEV does not (yet) list. It can only add
    # obligations: False never un-lists a KEV entry.
    actively_exploited: bool | None = None
    # When the operator learned of that exploitation. Absent: known since first detection.
    exploitation_known_at: AwareDatetime | None = None
    fix_available_at: AwareDatetime | None = None
    completed: dict[str, AwareDatetime] = Field(default_factory=dict, max_length=16)
    note: str | None = Field(default=None, max_length=500)

    @field_validator("detected_at", "evaluated_at", "exploitation_known_at", "fix_available_at")
    @classmethod
    def _utc(cls, value: datetime | None) -> datetime | None:
        return _to_utc(value)

    @field_validator("completed")
    @classmethod
    def _utc_completed(cls, value: dict[str, datetime]) -> dict[str, datetime]:
        for tier_id in value:
            if not TIER_ID_RE.match(tier_id):
                raise ValueError("completed keys must be tier ids like 'cra_early_warning'")
        return {tier_id: when.astimezone(UTC) for tier_id, when in sorted(value.items())}

    @model_validator(mode="after")
    def _exploitation_date_needs_exploitation(self) -> FindingEvaluation:
        if self.exploitation_known_at is not None and self.actively_exploited is not True:
            raise ValueError("exploitation_known_at requires actively_exploited: true")
        return self

    def timestamps(self) -> list[datetime]:
        fixed = [
            self.detected_at,
            self.evaluated_at,
            self.exploitation_known_at,
            self.fix_available_at,
        ]
        return [ts for ts in fixed if ts is not None] + list(self.completed.values())


def _earliest(a: datetime | None, b: datetime | None) -> datetime | None:
    """The earlier of two optional instants; a set value is never dropped."""
    return min((ts for ts in (a, b) if ts is not None), default=None)


def _latch_true(a: bool | None, b: bool | None) -> bool | None:
    """Toward more obligation: once True it stays True; False never overrides True."""
    if a is True or b is True:
        return True
    return b if b is not None else a


def merge_evaluations(
    stored: FindingEvaluation | None, incoming: FindingEvaluation | None
) -> FindingEvaluation | None:
    """Combine a stored evaluation with a new submission so no edit can slacken an obligation.

    The guarantee behind "deadlines cannot be extended" (ADR-014, ADR-016): resubmitting an
    evaluation can only tighten the picture, never loosen it.

    - Clock starts (`detected_at`, `evaluated_at`, `exploitation_known_at`, `fix_available_at`)
      only move earlier. A later timestamp cannot push a deadline back.
    - Obligation flags (`actively_exploited`, `uncontrolled_risk`) latch to True once set; a
      later False is ignored. They only ever add obligations.
    - Completions are write-once per tier: the first recorded time stands, so a met clock can
      never be un-met, re-dated, or flipped from met-late to met.
    - Assessments that genuinely get refined (`pain`, reachability, exploitability) and the
      free-text note take the latest stated value.

    Correcting a mistaken entry is deliberate and auditable, not a silent resubmission: it
    happens by issuing a new finding or by an operator with direct, logged database access.
    """
    if incoming is None:
        return stored
    if stored is None:
        return incoming
    completed = dict(stored.completed)
    for tier_id, when in incoming.completed.items():
        completed.setdefault(tier_id, when)  # write-once: first recorded time wins
    return FindingEvaluation(
        advisory_id=incoming.advisory_id,
        component_purl=incoming.component_purl,
        detected_at=_earliest(stored.detected_at, incoming.detected_at),
        evaluated_at=_earliest(stored.evaluated_at, incoming.evaluated_at),
        pain=incoming.pain if incoming.pain is not None else stored.pain,
        likely_exploitable=(
            incoming.likely_exploitable
            if incoming.likely_exploitable is not None
            else stored.likely_exploitable
        ),
        internet_reachable=(
            incoming.internet_reachable
            if incoming.internet_reachable is not None
            else stored.internet_reachable
        ),
        uncontrolled_risk=_latch_true(stored.uncontrolled_risk, incoming.uncontrolled_risk),
        actively_exploited=_latch_true(stored.actively_exploited, incoming.actively_exploited),
        exploitation_known_at=_earliest(
            stored.exploitation_known_at, incoming.exploitation_known_at
        ),
        fix_available_at=_earliest(stored.fix_available_at, incoming.fix_available_at),
        completed=completed,
        note=incoming.note if incoming.note is not None else stored.note,
    )


class SlaClock(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tier_id: str
    rule_ref: str
    force: Force
    basis: ClockBasis
    basis_at: datetime | None
    deadline_at: datetime | None
    completed_at: datetime | None
    presumptions: tuple[str, ...] = ()
    note: str | None = None
    # When this clock's timing (basis, deadline, completion) last changed, as far as this
    # engine knows: set by build_dossier against the previous dossier. A countdown reports a
    # clock revised after `since` even when time alone would not have changed its state.
    revised_at: datetime | None = None

    def same_timing(self, other: SlaClock) -> bool:
        return (self.basis, self.basis_at, self.deadline_at, self.completed_at) == (
            other.basis,
            other.basis_at,
            other.deadline_at,
            other.completed_at,
        )


def finding_id(component_purl: str, advisory_id: str) -> str:
    """Stable 128-bit identifier for one (component, vulnerability) pair."""
    return hashlib.sha256(f"{component_purl}\n{advisory_id}".encode()).hexdigest()[:32]


def validate_evaluation(
    evaluation: FindingEvaluation, profile: FrameworkProfile, now: datetime
) -> None:
    """Reject inputs that would make a clock lie: future timestamps or unknown tier ids."""
    if any(ts > now for ts in evaluation.timestamps()):
        raise ComplianceInputError(
            f"Evaluation for {evaluation.advisory_id} has a timestamp in the future"
        )
    known = {tier.tier_id for tier in profile.tiers}
    unknown = sorted(set(evaluation.completed) - known)
    if unknown:
        raise ComplianceInputError(
            f"Evaluation for {evaluation.advisory_id} completes unknown tiers: {', '.join(unknown)}"
        )


def state_at(clock: SlaClock, at: datetime) -> ClockState:
    if clock.basis_at is None or clock.deadline_at is None or clock.basis_at > at:
        return ClockState.CLOCK_NOT_STARTED
    if clock.completed_at is not None and clock.completed_at <= at:
        return ClockState.MET if clock.completed_at <= clock.deadline_at else ClockState.MET_LATE
    remaining = clock.deadline_at - at
    if remaining <= timedelta(0):
        return ClockState.OVERDUE
    if remaining <= DUE_SOON_WITHIN:
        return ClockState.DUE_SOON
    if remaining <= UPCOMING_WITHIN:
        return ClockState.UPCOMING
    return ClockState.ON_TRACK


def seconds_remaining(clock: SlaClock, at: datetime) -> int | None:
    """Whole seconds to the deadline (negative once overdue); None if done or not timed."""
    if clock.deadline_at is None or (clock.completed_at is not None and clock.completed_at <= at):
        return None
    return int((clock.deadline_at - at).total_seconds() // 1)


def humanize(seconds: int | None) -> str:
    if seconds is None:
        return "-"
    magnitude = abs(seconds)
    days, rest = divmod(magnitude, 86_400)
    hours, rest = divmod(rest, 3_600)
    minutes = rest // 60
    if days:
        text = f"{days}d {hours}h"
    elif hours:
        text = f"{hours}h {minutes}m"
    else:
        text = f"{minutes}m"
    return f"overdue by {text}" if seconds < 0 else text


def compute_clocks(
    profile: FrameworkProfile,
    advisory: Advisory,
    detected_at: datetime,
    evaluation: FindingEvaluation | None,
) -> tuple[SlaClock, ...]:
    clocks: list[SlaClock] = []
    for tier in profile.tiers:
        applies, presumptions, known_from = _applies(tier, advisory, evaluation)
        if not applies:
            continue
        clock = _clock(tier, advisory, detected_at, evaluation, presumptions, known_from)
        if clock is not None:
            clocks.append(clock)
    return tuple(clocks)


class _Exploitation(BaseModel):
    """Whether exploitation is known and since when: `since=None` means since detection."""

    model_config = ConfigDict(frozen=True)

    known: bool
    since: datetime | None = None
    source: str | None = None


def _exploitation(advisory: Advisory, evaluation: FindingEvaluation | None) -> _Exploitation:
    """The earliest moment active exploitation was known, from KEV or the operator.

    KEV gives a date, not a time: a listing counts from 00:00 UTC on its dateAdded, the
    earliest moment it can have been public. An operator assertion without
    `exploitation_known_at` counts from first detection, the stricter reading.
    """
    moments: list[tuple[datetime | None, str]] = []
    if advisory.kev is not None:
        listed = datetime.combine(advisory.kev.date_added, time.min, tzinfo=UTC)
        moments.append((listed, f"CISA KEV dateAdded {advisory.kev.date_added.isoformat()}"))
    if evaluation is not None and evaluation.actively_exploited is True:
        moments.append((evaluation.exploitation_known_at, "operator exploitation_known_at"))
    if not moments:
        return _Exploitation(known=False)
    if any(when is None for when, _ in moments):
        return _Exploitation(known=True)
    when, source = min(moments, key=lambda moment: moment[0] or datetime.min.replace(tzinfo=UTC))
    return _Exploitation(known=True, since=when, source=source)


def _applies(
    tier: SlaTier, advisory: Advisory, evaluation: FindingEvaluation | None
) -> tuple[bool, tuple[str, ...], _Exploitation | None]:
    """Whether a tier applies, the presumptions it rests on, and the exploitation it waits for.

    An obligation that exists only because of active exploitation cannot start before the
    exploitation was known: a finding detected in January and KEV-listed in April owes its
    24-hour CRA early warning from April, not from January.
    """
    if tier.applies_when is Applicability.ALWAYS:
        return True, (), None
    exploited = _exploitation(advisory, evaluation)
    if tier.applies_when is Applicability.ACTIVELY_EXPLOITED:
        return exploited.known, (), exploited
    if tier.applies_when is Applicability.PAIN_TIMED:
        # Unevaluated: the clock waits for the evaluation. PAIN 0-1: routine operations only.
        pain = evaluation.pain if evaluation is not None else None
        return pain is None or pain >= 2, (), None
    determined = evaluation.uncontrolled_risk if evaluation is not None else None
    if determined is not None:
        return determined, (), None
    grounds: list[str] = []
    if advisory.kev is not None:
        grounds.append("uncontrolled risk presumed: listed in CISA KEV")
    if evaluation is not None and evaluation.actively_exploited is True:
        grounds.append("uncontrolled risk presumed: actively exploited (operator)")
    severe = advisory.severity in {Severity.CRITICAL, Severity.HIGH}
    if severe:
        grounds.append(f"uncontrolled risk presumed: {advisory.severity.value} severity")
    # Severity holds from detection; exploitation only from when it was known.
    return bool(grounds), tuple(grounds), None if severe else exploited


def _clock(
    tier: SlaTier,
    advisory: Advisory,
    detected_at: datetime,
    evaluation: FindingEvaluation | None,
    presumptions: tuple[str, ...],
    exploited: _Exploitation | None = None,
) -> SlaClock | None:
    note: str | None = None
    basis = tier.clock_basis
    basis_at: datetime | None
    deadline_at: datetime | None = None
    found = list(presumptions)

    if tier.window_kind is WindowKind.KEV_DUE_DATE:
        if advisory.kev is None:
            return None
        basis_at = datetime.combine(advisory.kev.date_added, time.min, tzinfo=UTC)
        if advisory.kev.due_date is not None:
            deadline_at = datetime.combine(advisory.kev.due_date, END_OF_DAY)
        else:
            note = "The KEV entry has no due date"
    else:
        basis_at, note = _basis(tier.clock_basis, advisory, detected_at, evaluation)
        if (
            exploited is not None
            and exploited.since is not None
            and basis_at is not None
            and exploited.since > basis_at
        ):
            basis, basis_at = ClockBasis.EXPLOITATION_KNOWN, exploited.since
            found.append(f"starts when exploitation became known ({exploited.source})")
        window = _window(tier, evaluation, found)
        if window is None and tier.window_kind is WindowKind.PAIN_TABLE:
            if evaluation is not None and evaluation.pain is not None:
                return None  # a PAIN level this table does not time
            note = note or "Record PAIN (0-5), reachability and exploitability to time this"
        if basis_at is not None and window is not None:
            deadline_at = basis_at + window

    completed: datetime | None = None
    if evaluation is not None:
        completed = (
            evaluation.evaluated_at
            if tier.closed_by_evaluation
            else evaluation.completed.get(tier.tier_id)
        )
    return SlaClock(
        tier_id=tier.tier_id,
        rule_ref=tier.rule_ref,
        force=tier.force,
        basis=basis,
        basis_at=basis_at,
        deadline_at=deadline_at,
        completed_at=completed,
        presumptions=tuple(found),
        note=note,
    )


def _basis(
    basis: ClockBasis,
    advisory: Advisory,
    detected_at: datetime,
    evaluation: FindingEvaluation | None,
) -> tuple[datetime | None, str | None]:
    if basis is ClockBasis.DETECTED:
        return detected_at, None
    if basis is ClockBasis.EVALUATED:
        evaluated = evaluation.evaluated_at if evaluation is not None else None
        if evaluated is None:
            return None, "Record evaluated_at with PAIN, reachability and exploitability"
        return evaluated, None
    fixed_at = evaluation.fix_available_at if evaluation is not None else None
    if fixed_at is None:
        hint = (
            f" (fixed in {', '.join(advisory.fixed_versions)})" if advisory.fixed_versions else ""
        )
        return None, f"Record fix_available_at to start this clock{hint}"
    return fixed_at, None


def _window(
    tier: SlaTier, evaluation: FindingEvaluation | None, presumptions: list[str]
) -> timedelta | None:
    if tier.window_kind is WindowKind.FIXED:
        return tier.window
    if tier.pain_table is None or evaluation is None or evaluation.pain is None:
        return None
    row = tier.pain_table.get(evaluation.pain)
    if row is None:
        return None
    likely = evaluation.likely_exploitable
    if likely is None:
        likely = True
        presumptions.append("likely exploitable presumed (not evaluated)")
    if not likely:
        return row.nlev
    reachable = evaluation.internet_reachable
    if reachable is None:
        reachable = True
        presumptions.append("internet reachable presumed (not evaluated)")
    return row.irv_lev if reachable else row.nirv_lev


def effective_detection(
    ledger_first_detected: datetime, evaluation: FindingEvaluation | None
) -> datetime:
    """Detection only ever moves earlier: an operator who evaluated or knew earlier backdates it."""
    candidates = [ledger_first_detected]
    if evaluation is not None:
        candidates += [ts for ts in (evaluation.detected_at, evaluation.evaluated_at) if ts]
    return min(candidates)


def evaluation_for(
    advisory: Advisory, purl: str, evaluations: Mapping[tuple[str, str], FindingEvaluation]
) -> FindingEvaluation | None:
    """An evaluation may name the canonical id or any alias (e.g. the GHSA id)."""
    for name in (advisory.advisory_id, *advisory.aliases):
        found = evaluations.get((purl, name))
        if found is not None:
            return found
    return None
