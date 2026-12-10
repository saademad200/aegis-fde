"""`merge_evaluations` (ADR-016): a resubmission may only tighten an obligation."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from aegis.domain.compliance.clock import FindingEvaluation, merge_evaluations

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
PURL = "pkg:pypi/examplelib@1.0.0"
CVE = "CVE-2026-0001"


def _ev(**fields: object) -> FindingEvaluation:
    return FindingEvaluation(advisory_id=CVE, component_purl=PURL, **fields)  # type: ignore[arg-type]


def test_either_side_missing_returns_the_other() -> None:
    only = _ev(pain=3)
    assert merge_evaluations(None, None) is None
    assert merge_evaluations(None, only) is only
    assert merge_evaluations(only, None) is only


def test_start_times_only_move_earlier() -> None:
    early, late = NOW - timedelta(days=10), NOW - timedelta(days=2)
    stored = _ev(evaluated_at=early, fix_available_at=early, detected_at=early)
    # A later resubmission must not push any clock start forward.
    later = _ev(evaluated_at=late, fix_available_at=late, detected_at=late)
    merged = merge_evaluations(stored, later)
    assert merged is not None
    assert merged.evaluated_at == early
    assert merged.fix_available_at == early
    assert merged.detected_at == early
    # An earlier resubmission does pull the start back.
    earlier = NOW - timedelta(days=30)
    pulled = merge_evaluations(stored, _ev(evaluated_at=earlier))
    assert pulled is not None and pulled.evaluated_at == earlier


def test_a_start_time_is_never_dropped_once_set() -> None:
    stored = _ev(fix_available_at=NOW - timedelta(days=5))
    merged = merge_evaluations(stored, _ev(pain=2))  # new input omits the fix date
    assert merged is not None and merged.fix_available_at == stored.fix_available_at


def test_obligation_flags_latch_to_true() -> None:
    exploited = _ev(actively_exploited=True, exploitation_known_at=NOW - timedelta(days=1))
    retract = _ev(actively_exploited=False)
    merged = merge_evaluations(exploited, retract)
    assert merged is not None
    assert merged.actively_exploited is True  # False cannot un-latch it
    assert merged.exploitation_known_at == exploited.exploitation_known_at

    uncontrolled = merge_evaluations(_ev(uncontrolled_risk=True), _ev(uncontrolled_risk=False))
    assert uncontrolled is not None and uncontrolled.uncontrolled_risk is True

    # False then True still ends True; this order does add the obligation.
    added = merge_evaluations(_ev(uncontrolled_risk=False), _ev(uncontrolled_risk=True))
    assert added is not None and added.uncontrolled_risk is True


def test_exploitation_date_also_only_moves_earlier() -> None:
    known_late = _ev(actively_exploited=True, exploitation_known_at=NOW - timedelta(days=1))
    known_early = _ev(actively_exploited=True, exploitation_known_at=NOW - timedelta(days=9))
    merged = merge_evaluations(known_late, known_early)
    assert merged is not None
    assert merged.exploitation_known_at == NOW - timedelta(days=9)


def test_completions_are_write_once_per_tier() -> None:
    first = NOW - timedelta(days=3)
    stored = _ev(completed={"cra_early_warning": first})
    # A later time for the same tier is ignored: a met clock cannot be re-dated.
    merged = merge_evaluations(stored, _ev(completed={"cra_early_warning": NOW}))
    assert merged is not None and merged.completed == {"cra_early_warning": first}
    # An earlier time for the same tier is likewise ignored: no backdating met-late to met.
    backdate = merge_evaluations(
        stored, _ev(completed={"cra_early_warning": NOW - timedelta(days=9)})
    )
    assert backdate is not None and backdate.completed == {"cra_early_warning": first}
    # A new tier is added without disturbing the existing one.
    added = merge_evaluations(stored, _ev(completed={"cra_notification": NOW}))
    assert added is not None
    assert added.completed == {"cra_early_warning": first, "cra_notification": NOW}


def test_assessments_take_the_latest_stated_value() -> None:
    stored = _ev(pain=2, internet_reachable=True, likely_exploitable=True, note="first")
    refined = _ev(pain=4, internet_reachable=False, note="reassessed")
    merged = merge_evaluations(stored, refined)
    assert merged is not None
    assert (merged.pain, merged.internet_reachable) == (4, False)
    assert merged.likely_exploitable is True  # not restated, so kept
    assert merged.note == "reassessed"


def test_merge_preserves_the_model_invariant() -> None:
    # Whatever the inputs, the merged value still parses: exploitation_known_at implies the flag.
    merged = merge_evaluations(
        _ev(actively_exploited=True, exploitation_known_at=NOW - timedelta(days=2)),
        _ev(pain=3),
    )
    assert merged is not None
    with pytest.raises(ValueError, match="requires actively_exploited"):
        _ev(exploitation_known_at=NOW)  # guard still holds for direct construction
