from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from compliance_data import (
    EXAMPLE_GHSA,
    EXAMPLE_MODERATE,
    EXAMPLE_PURL,
    EXAMPLE_PYSEC,
    LOG4J_GHSA,
    LOG4J_PURL,
    kev_catalog,
)
from pydantic import ValidationError

from aegis.domain.compliance.advisories import Advisory, merge_records, parse_kev_catalog
from aegis.domain.compliance.advisories import parse_osv_record as osv
from aegis.domain.compliance.clock import (
    ClockState,
    FindingEvaluation,
    SlaClock,
    compute_clocks,
    effective_detection,
    evaluation_for,
    finding_id,
    humanize,
    seconds_remaining,
    state_at,
    validate_evaluation,
)
from aegis.domain.compliance.profiles import (
    FEDRAMP_PVR_TABLES,
    ClockBasis,
    FedrampClass,
    Force,
    Framework,
    profile_for,
)
from aegis.domain.errors import ComplianceInputError

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
KEV = parse_kev_catalog(kev_catalog(NOW.date()))
LOG4SHELL = merge_records(LOG4J_PURL, [osv(LOG4J_GHSA)], KEV)[0]
EXAMPLE_CVE, MODERATE = merge_records(
    EXAMPLE_PURL, [osv(EXAMPLE_PYSEC), osv(EXAMPLE_GHSA), osv(EXAMPLE_MODERATE)], KEV
)


def _by_tier(clocks: tuple[SlaClock, ...]) -> dict[str, SlaClock]:
    return {clock.tier_id: clock for clock in clocks}


def _evaluation(advisory: Advisory, purl: str, **fields: object) -> FindingEvaluation:
    return FindingEvaluation(advisory_id=advisory.advisory_id, component_purl=purl, **fields)  # type: ignore[arg-type]


# --------------------------------------------------------------------------- state machine
def test_state_machine_bands_are_inclusive_at_their_thresholds() -> None:
    basis = NOW - timedelta(days=30)
    deadline = NOW + timedelta(days=30)
    clock = SlaClock(
        tier_id="t",
        rule_ref="r",
        force=Force.MUST,
        basis=ClockBasis.DETECTED,
        basis_at=basis,
        deadline_at=deadline,
        completed_at=None,
    )
    assert state_at(clock, basis - timedelta(seconds=1)) is ClockState.CLOCK_NOT_STARTED
    assert state_at(clock, basis) is ClockState.ON_TRACK
    assert state_at(clock, deadline - timedelta(days=14, seconds=1)) is ClockState.ON_TRACK
    assert state_at(clock, deadline - timedelta(days=14)) is ClockState.UPCOMING
    assert state_at(clock, deadline - timedelta(hours=72)) is ClockState.DUE_SOON
    assert state_at(clock, deadline - timedelta(seconds=1)) is ClockState.DUE_SOON
    assert state_at(clock, deadline) is ClockState.OVERDUE

    on_time = clock.model_copy(update={"completed_at": deadline})
    late = clock.model_copy(update={"completed_at": deadline + timedelta(seconds=1)})
    assert state_at(on_time, deadline + timedelta(days=9)) is ClockState.MET
    assert state_at(late, deadline + timedelta(days=9)) is ClockState.MET_LATE
    # Completion recorded for a later instant does not count before that instant.
    assert state_at(late, deadline) is ClockState.OVERDUE
    assert seconds_remaining(on_time, deadline) is None
    assert seconds_remaining(clock, deadline + timedelta(hours=1)) == -3600


def test_humanize() -> None:
    assert humanize(None) == "-"
    assert humanize(59) == "0m"
    assert humanize(3 * 3600 + 5 * 60) == "3h 5m"
    assert humanize(90_061) == "1d 1h"
    assert humanize(-3600) == "overdue by 1h 0m"


# --------------------------------------------------------------------------- EU CRA
def test_cra_times_only_actively_exploited_vulnerabilities() -> None:
    profile = profile_for(Framework.EU_CRA_ART14)
    detected = NOW - timedelta(hours=30)
    clocks = _by_tier(compute_clocks(profile, EXAMPLE_CVE, detected, None))
    assert set(clocks) == {"cra_early_warning", "cra_notification", "cra_final_report"}
    assert clocks["cra_early_warning"].deadline_at == detected + timedelta(hours=24)
    assert state_at(clocks["cra_early_warning"], NOW) is ClockState.OVERDUE
    assert state_at(clocks["cra_notification"], NOW) is ClockState.DUE_SOON
    final = clocks["cra_final_report"]
    assert state_at(final, NOW) is ClockState.CLOCK_NOT_STARTED
    assert final.note is not None and "fixed in 1.0.1" in final.note

    assert compute_clocks(profile, MODERATE, detected, None) == ()


def test_cra_final_report_runs_fourteen_days_from_the_fix() -> None:
    profile = profile_for(Framework.EU_CRA_ART14)
    fix = NOW - timedelta(days=1)  # after the KEV listing (yesterday), so the fix sets the clock
    evaluation = _evaluation(
        EXAMPLE_CVE,
        EXAMPLE_PURL,
        fix_available_at=fix,
        completed={"cra_early_warning": NOW - timedelta(hours=29)},
    )
    clocks = _by_tier(compute_clocks(profile, EXAMPLE_CVE, NOW - timedelta(hours=30), evaluation))
    assert clocks["cra_final_report"].deadline_at == fix + timedelta(days=14)
    assert state_at(clocks["cra_final_report"], NOW) is ClockState.UPCOMING
    assert state_at(clocks["cra_early_warning"], NOW) is ClockState.MET


def test_operator_recorded_exploitation_starts_cra_clocks_but_cannot_remove_them() -> None:
    profile = profile_for(Framework.EU_CRA_ART14)
    detected = NOW - timedelta(hours=1)
    exploited = _evaluation(MODERATE, EXAMPLE_PURL, actively_exploited=True)
    clocks = _by_tier(compute_clocks(profile, MODERATE, detected, exploited))
    assert set(clocks) == {"cra_early_warning", "cra_notification", "cra_final_report"}
    assert state_at(clocks["cra_early_warning"], NOW) is ClockState.DUE_SOON

    denied = _evaluation(EXAMPLE_CVE, EXAMPLE_PURL, actively_exploited=False)
    assert len(compute_clocks(profile, EXAMPLE_CVE, detected, denied)) == 3  # KEV still counts


def _listed_on(advisory: Advisory, listed: datetime) -> Advisory:
    assert advisory.kev is not None
    kev = advisory.kev.model_copy(update={"date_added": listed.date()})
    return advisory.model_copy(update={"kev": kev})


def test_cra_clocks_start_when_exploitation_became_known_not_at_detection() -> None:
    profile = profile_for(Framework.EU_CRA_ART14)
    detected = NOW - timedelta(days=90)  # found long before anyone exploited it
    listed_today = _listed_on(EXAMPLE_CVE, NOW)
    clocks = _by_tier(compute_clocks(profile, listed_today, detected, None))
    warning = clocks["cra_early_warning"]
    midnight = datetime(2026, 12, 9, tzinfo=UTC)
    assert warning.basis is ClockBasis.EXPLOITATION_KNOWN
    assert (warning.basis_at, warning.deadline_at) == (midnight, midnight + timedelta(hours=24))
    assert warning.presumptions == (
        "starts when exploitation became known (CISA KEV dateAdded 2026-12-09)",
    )
    assert state_at(warning, NOW) is ClockState.DUE_SOON
    assert state_at(warning, NOW - timedelta(days=1)) is ClockState.CLOCK_NOT_STARTED

    # Detected after the listing: awareness is detection, and nothing moves.
    fresh = _by_tier(compute_clocks(profile, listed_today, NOW, None))["cra_early_warning"]
    assert (fresh.basis, fresh.basis_at, fresh.presumptions) == (ClockBasis.DETECTED, NOW, ())


def test_operator_exploitation_date_moves_the_clock_and_its_absence_does_not() -> None:
    profile = profile_for(Framework.EU_CRA_ART14)
    detected = NOW - timedelta(days=30)
    learned = NOW - timedelta(hours=2)
    dated = _evaluation(
        MODERATE, EXAMPLE_PURL, actively_exploited=True, exploitation_known_at=learned
    )
    warning = _by_tier(compute_clocks(profile, MODERATE, detected, dated))["cra_early_warning"]
    assert (warning.basis, warning.basis_at) == (ClockBasis.EXPLOITATION_KNOWN, learned)
    assert warning.presumptions == (
        "starts when exploitation became known (operator exploitation_known_at)",
    )
    assert state_at(warning, NOW) is ClockState.DUE_SOON

    undated = _evaluation(MODERATE, EXAMPLE_PURL, actively_exploited=True)
    strict = _by_tier(compute_clocks(profile, MODERATE, detected, undated))["cra_early_warning"]
    assert (strict.basis_at, state_at(strict, NOW)) == (detected, ClockState.OVERDUE)

    # KEV listed yesterday, operator knew three days ago: the earlier moment wins.
    earlier = _evaluation(
        EXAMPLE_CVE,
        EXAMPLE_PURL,
        actively_exploited=True,
        exploitation_known_at=NOW - timedelta(days=3),
    )
    both = _by_tier(compute_clocks(profile, EXAMPLE_CVE, detected, earlier))["cra_early_warning"]
    assert both.basis_at == NOW - timedelta(days=3)

    with pytest.raises(ValidationError, match="requires actively_exploited"):
        _evaluation(MODERATE, EXAMPLE_PURL, exploitation_known_at=learned)
    with pytest.raises(ComplianceInputError, match="future"):
        future = _evaluation(
            MODERATE,
            EXAMPLE_PURL,
            actively_exploited=True,
            exploitation_known_at=NOW + timedelta(minutes=1),
        )
        validate_evaluation(future, profile, NOW)


def test_fda_clock_presumed_from_kev_alone_waits_for_the_listing() -> None:
    profile = profile_for(Framework.MEDTECH_POSTMARKET)
    detected = NOW - timedelta(days=90)
    moderate_listed = _listed_on(EXAMPLE_CVE, NOW).model_copy(
        update={"severity": MODERATE.severity}
    )
    clocks = _by_tier(compute_clocks(profile, moderate_listed, detected, None))
    communication = clocks["fda_customer_communication"]
    assert communication.basis is ClockBasis.EXPLOITATION_KNOWN
    assert communication.deadline_at == datetime(2026, 12, 9, tzinfo=UTC) + timedelta(days=30)


def test_operator_exploitation_never_invents_a_kev_due_date() -> None:
    profile = profile_for(Framework.FEDRAMP_CR26_VDR, FedrampClass.B)
    exploited = _evaluation(MODERATE, EXAMPLE_PURL, actively_exploited=True)
    tiers = _by_tier(compute_clocks(profile, MODERATE, NOW, exploited))
    assert "fedramp_kev" not in tiers
    medtech = profile_for(Framework.MEDTECH_POSTMARKET)
    fda = compute_clocks(medtech, MODERATE, NOW, exploited)
    assert fda[0].presumptions == ("uncontrolled risk presumed: actively exploited (operator)",)


# --------------------------------------------------------------------------- FedRAMP CR26
def test_fedramp_unevaluated_finding_waits_for_evaluation() -> None:
    profile = profile_for(Framework.FEDRAMP_CR26_VDR, FedrampClass.C)
    detected = NOW - timedelta(days=1)
    clocks = _by_tier(compute_clocks(profile, LOG4SHELL, detected, None))
    assert set(clocks) == {
        "fedramp_evaluate",
        "fedramp_mitigate",
        "fedramp_kev",
        "fedramp_accepted",
    }
    assert clocks["fedramp_evaluate"].deadline_at == detected + timedelta(days=5)
    assert state_at(clocks["fedramp_evaluate"], NOW) is ClockState.UPCOMING  # 96 h left
    assert state_at(clocks["fedramp_evaluate"], NOW + timedelta(days=1)) is ClockState.DUE_SOON
    for tier in ("fedramp_mitigate", "fedramp_accepted"):
        assert state_at(clocks[tier], NOW) is ClockState.CLOCK_NOT_STARTED
        assert clocks[tier].note is not None and "evaluated_at" in clocks[tier].note
    kev = clocks["fedramp_kev"]
    assert kev.basis_at == datetime(2021, 12, 10, tzinfo=UTC)
    assert kev.deadline_at == datetime(2021, 12, 24, 23, 59, 59, tzinfo=UTC)
    assert state_at(kev, NOW) is ClockState.OVERDUE


def test_fedramp_pain_table_with_presumed_reachability_and_exploitability() -> None:
    profile = profile_for(Framework.FEDRAMP_CR26_VDR, FedrampClass.C)
    evaluated = NOW - timedelta(days=1)
    evaluation = _evaluation(LOG4SHELL, LOG4J_PURL, evaluated_at=evaluated, pain=3)
    clocks = _by_tier(compute_clocks(profile, LOG4SHELL, NOW - timedelta(days=2), evaluation))
    mitigate = clocks["fedramp_mitigate"]
    assert mitigate.deadline_at == evaluated + FEDRAMP_PVR_TABLES[FedrampClass.C][3].irv_lev
    assert mitigate.presumptions == (
        "likely exploitable presumed (not evaluated)",
        "internet reachable presumed (not evaluated)",
    )
    assert state_at(clocks["fedramp_evaluate"], NOW) is ClockState.MET  # closed by evaluating
    assert clocks["fedramp_accepted"].deadline_at == evaluated + timedelta(days=192)


def test_fedramp_pain_columns_and_routine_levels() -> None:
    profile = profile_for(Framework.FEDRAMP_CR26_VDR, FedrampClass.D)
    evaluated = NOW - timedelta(hours=1)
    row = FEDRAMP_PVR_TABLES[FedrampClass.D][5]
    cases = [
        ({"likely_exploitable": False}, row.nlev),
        ({"likely_exploitable": True, "internet_reachable": False}, row.nirv_lev),
        ({"likely_exploitable": True, "internet_reachable": True}, row.irv_lev),
    ]
    for extra, window in cases:
        evaluation = _evaluation(MODERATE, EXAMPLE_PURL, evaluated_at=evaluated, pain=5, **extra)
        mitigate = _by_tier(compute_clocks(profile, MODERATE, evaluated, evaluation))
        assert mitigate["fedramp_mitigate"].deadline_at == evaluated + window
        assert mitigate["fedramp_mitigate"].presumptions == ()

    routine = _evaluation(MODERATE, EXAMPLE_PURL, evaluated_at=evaluated, pain=1)
    assert "fedramp_mitigate" not in _by_tier(compute_clocks(profile, MODERATE, evaluated, routine))


def test_fedramp_requires_its_class_and_only_its_class() -> None:
    with pytest.raises(ComplianceInputError, match="fedramp_class"):
        profile_for(Framework.FEDRAMP_CR26_VDR)
    with pytest.raises(ComplianceInputError, match="only to FEDRAMP"):
        profile_for(Framework.EU_CRA_ART14, FedrampClass.B)


# --------------------------------------------------------------------------- FDA postmarket
def test_medtech_presumes_uncontrolled_risk_for_kev_and_high_severity_only() -> None:
    profile = profile_for(Framework.MEDTECH_POSTMARKET)
    detected = NOW - timedelta(days=10)
    clocks = _by_tier(compute_clocks(profile, LOG4SHELL, detected, None))
    assert clocks["fda_customer_communication"].deadline_at == detected + timedelta(days=30)
    assert clocks["fda_fix_distributed"].deadline_at == detected + timedelta(days=60)
    assert clocks["fda_customer_communication"].presumptions == (
        "uncontrolled risk presumed: listed in CISA KEV",
        "uncontrolled risk presumed: CRITICAL severity",
    )
    assert clocks["fda_customer_communication"].basis is ClockBasis.DETECTED
    assert compute_clocks(profile, MODERATE, detected, None) == ()

    controlled = _evaluation(LOG4SHELL, LOG4J_PURL, uncontrolled_risk=False)
    assert compute_clocks(profile, LOG4SHELL, detected, controlled) == ()
    uncontrolled = _evaluation(MODERATE, EXAMPLE_PURL, uncontrolled_risk=True)
    assert len(compute_clocks(profile, MODERATE, detected, uncontrolled)) == 2


def test_every_shipped_tier_is_unverified_and_cited() -> None:
    profiles = [
        profile_for(Framework.EU_CRA_ART14),
        profile_for(Framework.MEDTECH_POSTMARKET),
        *(profile_for(Framework.FEDRAMP_CR26_VDR, cls) for cls in FedrampClass),
    ]
    for profile in profiles:
        for tier in profile.tiers:
            assert tier.verified is False, tier.tier_id
            assert tier.citation_url.startswith("https://"), tier.tier_id
            assert tier.source_version, tier.tier_id


# --------------------------------------------------------------------------- operator input
def test_evaluation_timestamps_are_normalized_to_utc_and_naive_ones_rejected() -> None:
    plus5 = timezone(timedelta(hours=5))
    evaluation = _evaluation(
        LOG4SHELL,
        LOG4J_PURL,
        detected_at=datetime(2026, 12, 9, 10, 0, tzinfo=plus5),
        completed={"fedramp_kev": datetime(2026, 12, 9, 11, 0, tzinfo=plus5)},
    )
    assert evaluation.detected_at == datetime(2026, 12, 9, 5, 0, tzinfo=UTC)
    assert evaluation.completed["fedramp_kev"].tzinfo == UTC
    with pytest.raises(ValidationError):
        _evaluation(LOG4SHELL, LOG4J_PURL, detected_at=datetime(2026, 12, 9, 10, 0))
    with pytest.raises(ValidationError):
        _evaluation(LOG4SHELL, LOG4J_PURL, completed={"Bad-Tier!": NOW})
    with pytest.raises(ValidationError):
        _evaluation(LOG4SHELL, LOG4J_PURL, pain=6)


def test_evaluations_cannot_be_future_dated_or_complete_unknown_tiers() -> None:
    profile = profile_for(Framework.EU_CRA_ART14)
    future = _evaluation(LOG4SHELL, LOG4J_PURL, evaluated_at=NOW + timedelta(minutes=1))
    with pytest.raises(ComplianceInputError, match="future"):
        validate_evaluation(future, profile, NOW)
    foreign = _evaluation(LOG4SHELL, LOG4J_PURL, completed={"fedramp_kev": NOW})
    with pytest.raises(ComplianceInputError, match="unknown tiers: fedramp_kev"):
        validate_evaluation(foreign, profile, NOW)
    validate_evaluation(_evaluation(LOG4SHELL, LOG4J_PURL, evaluated_at=NOW), profile, NOW)


def test_detection_only_moves_earlier_and_evaluations_match_aliases() -> None:
    ledger = NOW - timedelta(days=1)
    earlier = _evaluation(LOG4SHELL, LOG4J_PURL, evaluated_at=NOW - timedelta(days=3))
    later = _evaluation(LOG4SHELL, LOG4J_PURL, detected_at=NOW)
    assert effective_detection(ledger, None) == ledger
    assert effective_detection(ledger, earlier) == NOW - timedelta(days=3)
    assert effective_detection(ledger, later) == ledger

    by_ghsa = FindingEvaluation(advisory_id="GHSA-jfh8-c2jp-5v3q", component_purl=LOG4J_PURL)
    index = {(LOG4J_PURL, "GHSA-jfh8-c2jp-5v3q"): by_ghsa}
    assert evaluation_for(LOG4SHELL, LOG4J_PURL, index) is by_ghsa
    assert evaluation_for(LOG4SHELL, EXAMPLE_PURL, index) is None


def test_finding_id_is_stable_and_pair_specific() -> None:
    first = finding_id(LOG4J_PURL, "CVE-2021-44228")
    assert first == finding_id(LOG4J_PURL, "CVE-2021-44228")
    assert len(first) == 32 and int(first, 16) >= 0
    assert first != finding_id(LOG4J_PURL, "GHSA-jfh8-c2jp-5v3q")
    assert first != finding_id(EXAMPLE_PURL, "CVE-2021-44228")
