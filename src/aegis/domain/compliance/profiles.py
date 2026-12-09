"""Regulatory SLA profiles as data, each tier carrying its own source (ADR-014).

The engine applies whatever a profile says and embeds the profile in every dossier. Aegis
never sets `verified=True`: that is the deploying organization's compliance owner confirming
a tier against its source. Defaults were checked against these sources on 2026-12-09:

- EU CRA Art. 14(2): the Commission's CRA reporting page and ENISA's Single Reporting Platform
  FAQ (24 h and 72 h from awareness; final report 14 days after a corrective measure is
  available). Applies from 2026-09-11.
- FedRAMP CR26 VDR/VER: the canonical machine-readable rules (FedRAMP/rules,
  fedramp-consolidated-rules.json, CR26.v33, last updated 2026-12-03). CR26 replaced CVSS
  bands with PAIN x internet reachability x likely exploitability, timed from *evaluation*.
  Mandatory 2026-12-07, grace period until 2027-03-07. Class a sets no numeric timeframes and
  is not offered.
- FDA, "Postmarket Management of Cybersecurity in Medical Devices" (December 2016, nonbinding),
  section VII.B conditions (2) and (3): 30 and 60 days after learning of the vulnerability.
"""

from __future__ import annotations

from datetime import date, timedelta
from enum import StrEnum
from typing import Final

from pydantic import BaseModel, ConfigDict

from aegis.domain.errors import ComplianceInputError


class Framework(StrEnum):
    EU_CRA_ART14 = "EU_CRA_ART14"
    FEDRAMP_CR26_VDR = "FEDRAMP_CR26_VDR"
    MEDTECH_POSTMARKET = "MEDTECH_POSTMARKET"


class FedrampClass(StrEnum):
    B = "b"
    C = "c"
    D = "d"


class Force(StrEnum):
    MUST = "MUST"
    SHOULD = "SHOULD"
    GUIDANCE = "GUIDANCE"


class ClockBasis(StrEnum):
    DETECTED = "detected"
    EVALUATED = "evaluated"
    FIX_AVAILABLE = "fix_available"
    KEV_DUE_DATE = "kev_due_date"
    # Set on a clock, never on a tier: the tier's basis, moved later to when the active
    # exploitation its obligation rests on became known (ADR-014).
    EXPLOITATION_KNOWN = "exploitation_known"


class Applicability(StrEnum):
    ALWAYS = "always"
    ACTIVELY_EXPLOITED = "actively_exploited"  # CISA KEV-listed, or recorded by the operator
    PAIN_TIMED = "pain_timed"
    UNCONTROLLED_RISK = "uncontrolled_risk"


class WindowKind(StrEnum):
    FIXED = "fixed"
    PAIN_TABLE = "pain_table"
    KEV_DUE_DATE = "kev_due_date"


class PainRow(BaseModel):
    """FedRAMP VDR-TFR-PVR columns for one PAIN level."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    irv_lev: timedelta
    nirv_lev: timedelta
    nlev: timedelta


class SlaTier(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tier_id: str
    title: str
    rule_ref: str
    force: Force
    applies_when: Applicability
    clock_basis: ClockBasis
    window_kind: WindowKind
    window: timedelta | None = None
    pain_table: dict[int, PainRow] | None = None
    citation_url: str
    source_version: str
    closed_by_evaluation: bool = False
    verified: bool = False


class FrameworkProfile(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    framework: Framework
    variant: str | None
    title: str
    in_force_from: date | None
    grace_until: date | None
    citation_url: str
    tiers: tuple[SlaTier, ...]


CRA_GUIDANCE_URL: Final = "https://digital-strategy.ec.europa.eu/en/policies/cra-reporting"
CRA_REGULATION_URL: Final = "https://eur-lex.europa.eu/eli/reg/2024/2847/oj"
CRA_SOURCE: Final = (
    "Regulation (EU) 2024/2847 Art. 14(2); Commission CRA reporting guidance (checked 2026-12-09)"
)
FEDRAMP_RULES_URL: Final = (
    "https://raw.githubusercontent.com/FedRAMP/rules/main/fedramp-consolidated-rules.json"
)
FEDRAMP_REFERENCE_URL: Final = (
    "https://www.fedramp.gov/2026/reference/vulnerability-detection-and-response/"
)
FEDRAMP_SOURCE: Final = "FedRAMP Consolidated Rules CR26.v33 (last updated 2026-12-03)"
FDA_GUIDANCE_URL: Final = (
    "https://www.fda.gov/regulatory-information/search-fda-guidance-documents/"
    "postmarket-management-cybersecurity-medical-devices"
)
FDA_SOURCE: Final = (
    "FDA, Postmarket Management of Cybersecurity in Medical Devices (Dec 2016, nonbinding), §VII.B"
)


def _days(*values: int | timedelta) -> tuple[timedelta, ...]:
    return tuple(v if isinstance(v, timedelta) else timedelta(days=v) for v in values)


def _rows(table: dict[int, tuple[timedelta, ...]]) -> dict[int, PainRow]:
    return {
        pain: PainRow(irv_lev=irv, nirv_lev=nirv, nlev=nlev)
        for pain, (irv, nirv, nlev) in table.items()
    }


# VDR-TFR-PVR "Mitigation and Remediation Expectations": PAIN -> (LEV+IRV, LEV+NIRV, NLEV).
# PAIN 0 and 1 carry no timeframe (VDR-TFR-RMN: routine operations).
FEDRAMP_PVR_TABLES: Final[dict[FedrampClass, dict[int, PainRow]]] = {
    FedrampClass.B: _rows(
        {2: _days(96, 160, 192), 3: _days(32, 64, 192), 4: _days(8, 32, 64), 5: _days(4, 8, 32)}
    ),
    FedrampClass.C: _rows(
        {2: _days(48, 128, 192), 3: _days(16, 32, 128), 4: _days(4, 8, 64), 5: _days(2, 4, 16)}
    ),
    FedrampClass.D: _rows(
        {
            2: _days(24, 96, 192),
            3: _days(8, 16, 64),
            4: _days(2, 8, 32),
            5: _days(timedelta(hours=12), 1, 8),
        }
    ),
}
# VER-TFR-EVU "Evaluate Vulnerabilities Quickly": days from detection.
FEDRAMP_EVALUATE_DAYS: Final = {FedrampClass.B: 7, FedrampClass.C: 5, FedrampClass.D: 2}
# VER-TFR-MAV: not fully mitigated or remediated within 192 days of evaluation -> accepted.
FEDRAMP_ACCEPTED_AFTER: Final = timedelta(days=192)


def _cra_profile() -> FrameworkProfile:
    def tier(tier_id: str, title: str, ref: str, basis: ClockBasis, window: timedelta) -> SlaTier:
        return SlaTier(
            tier_id=tier_id,
            title=title,
            rule_ref=ref,
            force=Force.MUST,
            applies_when=Applicability.ACTIVELY_EXPLOITED,
            clock_basis=basis,
            window_kind=WindowKind.FIXED,
            window=window,
            citation_url=CRA_GUIDANCE_URL,
            source_version=CRA_SOURCE,
        )

    return FrameworkProfile(
        framework=Framework.EU_CRA_ART14,
        variant=None,
        title="EU Cyber Resilience Act, Article 14 (actively exploited vulnerabilities)",
        in_force_from=date(2026, 9, 11),
        grace_until=None,
        citation_url=CRA_REGULATION_URL,
        tiers=(
            tier(
                "cra_early_warning",
                "Early warning notification to the CSIRT and ENISA",
                "CRA Art. 14(2)(a)",
                ClockBasis.DETECTED,
                timedelta(hours=24),
            ),
            tier(
                "cra_notification",
                "Vulnerability notification with initial assessment",
                "CRA Art. 14(2)(b)",
                ClockBasis.DETECTED,
                timedelta(hours=72),
            ),
            tier(
                "cra_final_report",
                "Final report after a corrective or mitigating measure is available",
                "CRA Art. 14(2)(c)",
                ClockBasis.FIX_AVAILABLE,
                timedelta(days=14),
            ),
        ),
    )


def _fedramp_tier(
    tier_id: str,
    title: str,
    ref: str,
    force: Force,
    applies: Applicability,
    basis: ClockBasis,
    kind: WindowKind,
    *,
    window: timedelta | None = None,
    pain_table: dict[int, PainRow] | None = None,
    closed_by_evaluation: bool = False,
) -> SlaTier:
    return SlaTier(
        tier_id=tier_id,
        title=title,
        rule_ref=ref,
        force=force,
        applies_when=applies,
        clock_basis=basis,
        window_kind=kind,
        window=window,
        pain_table=pain_table,
        closed_by_evaluation=closed_by_evaluation,
        citation_url=FEDRAMP_RULES_URL,
        source_version=FEDRAMP_SOURCE,
    )


def _fedramp_profile(fedramp_class: FedrampClass) -> FrameworkProfile:
    return FrameworkProfile(
        framework=Framework.FEDRAMP_CR26_VDR,
        variant=f"class-{fedramp_class.value}",
        title=(
            "FedRAMP Consolidated Rules 2026: Vulnerability Detection and Response "
            f"(class {fedramp_class.value})"
        ),
        in_force_from=date(2026, 12, 7),
        grace_until=date(2027, 3, 7),
        citation_url=FEDRAMP_REFERENCE_URL,
        tiers=(
            _fedramp_tier(
                "fedramp_evaluate",
                "Evaluate the detected vulnerability (PAIN, reachability, exploitability)",
                "VER-TFR-EVU",
                Force.SHOULD,
                Applicability.ALWAYS,
                ClockBasis.DETECTED,
                WindowKind.FIXED,
                window=timedelta(days=FEDRAMP_EVALUATE_DAYS[fedramp_class]),
                closed_by_evaluation=True,
            ),
            _fedramp_tier(
                "fedramp_mitigate",
                "Mitigate or remediate within the PAIN timeframe",
                "VDR-TFR-PVR",
                Force.SHOULD,
                Applicability.PAIN_TIMED,
                ClockBasis.EVALUATED,
                WindowKind.PAIN_TABLE,
                pain_table=FEDRAMP_PVR_TABLES[fedramp_class],
            ),
            _fedramp_tier(
                "fedramp_kev",
                "Remediate by the CISA KEV catalog due date",
                "VDR-TFR-KEV",
                Force.SHOULD,
                Applicability.ACTIVELY_EXPLOITED,
                ClockBasis.KEV_DUE_DATE,
                WindowKind.KEV_DUE_DATE,
            ),
            _fedramp_tier(
                "fedramp_accepted",
                "Fully mitigate or remediate before it becomes an accepted vulnerability",
                "VER-TFR-MAV",
                Force.MUST,
                Applicability.ALWAYS,
                ClockBasis.EVALUATED,
                WindowKind.FIXED,
                window=FEDRAMP_ACCEPTED_AFTER,
            ),
        ),
    )


def _medtech_profile() -> FrameworkProfile:
    def tier(tier_id: str, title: str, ref: str, days: int) -> SlaTier:
        return SlaTier(
            tier_id=tier_id,
            title=title,
            rule_ref=ref,
            force=Force.GUIDANCE,
            applies_when=Applicability.UNCONTROLLED_RISK,
            clock_basis=ClockBasis.DETECTED,
            window_kind=WindowKind.FIXED,
            window=timedelta(days=days),
            citation_url=FDA_GUIDANCE_URL,
            source_version=FDA_SOURCE,
        )

    return FrameworkProfile(
        framework=Framework.MEDTECH_POSTMARKET,
        variant=None,
        title="FDA postmarket cybersecurity: uncontrolled risk to safety and essential performance",
        in_force_from=None,
        grace_until=None,
        citation_url=FDA_GUIDANCE_URL,
        tiers=(
            tier(
                "fda_customer_communication",
                "Communicate with customers, identify compensating controls, plan remediation",
                "FDA guidance §VII.B condition (2)",
                30,
            ),
            tier(
                "fda_fix_distributed",
                "Fix, validate and distribute the deployable fix",
                "FDA guidance §VII.B condition (3)",
                60,
            ),
        ),
    )


def profile_for(
    framework: Framework, fedramp_class: FedrampClass | None = None
) -> FrameworkProfile:
    if framework is Framework.FEDRAMP_CR26_VDR:
        if fedramp_class is None:
            raise ComplianceInputError("fedramp_class (b, c or d) is required for FEDRAMP_CR26_VDR")
        return _fedramp_profile(fedramp_class)
    if fedramp_class is not None:
        raise ComplianceInputError("fedramp_class applies only to FEDRAMP_CR26_VDR")
    if framework is Framework.EU_CRA_ART14:
        return _cra_profile()
    return _medtech_profile()
