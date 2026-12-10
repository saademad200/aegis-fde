"""Assemble the auditor-facing compliance dossier and its canonical, hashable form (ADR-014).

The dossier is serialized exactly once, as sorted-key, whitespace-free UTF-8 JSON. Those bytes
are what is stored, exported as `dossier.json`, and hashed into the append-only log, so
`sha256sum` on an exported file proves it is the document Aegis produced. Clock states inside
a dossier are as of `generated_at`; live views recompute them from the stored deadlines.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import datetime
from enum import StrEnum
from typing import Final, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from aegis.domain.compliance.advisories import Advisory, AdvisoryLookup, SourceSnapshot
from aegis.domain.compliance.clock import (
    ClockState,
    FindingEvaluation,
    SlaClock,
    compute_clocks,
    effective_detection,
    finding_id,
    state_at,
)
from aegis.domain.compliance.cvss import SEVERITY_RANK, Severity
from aegis.domain.compliance.ledger import StoredFinding
from aegis.domain.compliance.profiles import (
    CRA_REGULATION_URL,
    FDA_GUIDANCE_URL,
    FEDRAMP_RULES_URL,
    Framework,
    FrameworkProfile,
)
from aegis.domain.compliance.sbom import Sbom, SbomComponent, query_purl
from aegis.domain.errors import ComplianceInputError

SCHEMA_VERSION: Final = "aegis.compliance.dossier/2"
SchemaVersion = Literal["aegis.compliance.dossier/1", "aegis.compliance.dossier/2"]
WATCHLIST_ID_PATTERN: Final = r"^[a-z0-9][a-z0-9_.-]{0,63}$"
DEFAULTS_CHECKED_ON: Final = "2026-12-09"


class GapStatus(StrEnum):
    PRESENT = "PRESENT"
    PARTIAL = "PARTIAL"
    MISSING = "MISSING"


class GapSource(StrEnum):
    DERIVED = "derived"
    ATTESTED = "attested"


class EvidenceAttestation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    present: bool
    reference: str | None = Field(default=None, max_length=500)


class GapItem(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    artifact_id: str
    title: str
    rule_ref: str
    citation_url: str
    source: GapSource
    status: GapStatus
    detail: str


class SbomInfo(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    format: str
    spec_version: str
    document_sha256: str
    components_total: int
    components_queryable: int
    unique_purls: int


class Finding(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    finding_id: str
    component_purl: str
    component: SbomComponent
    advisory: Advisory
    detected_at: datetime
    evaluation: FindingEvaluation | None
    clocks: tuple[SlaClock, ...]


class WithdrawnFinding(BaseModel):
    """A finding tracked in the previous dossier but absent from the current SBOM and feeds.

    Removing a component, or an advisory being withdrawn, does not end a regulatory
    obligation (ADR-016). Rather than let such a finding vanish silently, the dossier records
    it, with the obligations that were still unmet when it was last seen.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    finding_id: str
    component_purl: str
    advisory_id: str
    advisory_summary: str
    severity: str
    last_seen_at: datetime
    open_obligations: tuple[str, ...]


class DossierSummary(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    findings_total: int
    kev_findings: int
    by_severity: dict[str, int]
    clocks_by_state: dict[str, int]
    withdrawn_total: int = 0
    withdrawn_with_open_obligations: int = 0


class ComplianceDossier(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: SchemaVersion = SCHEMA_VERSION
    organization_id: UUID
    watchlist_id: str = Field(pattern=WATCHLIST_ID_PATTERN)
    generated_at: datetime
    profile: FrameworkProfile
    sbom: SbomInfo
    sources: SourceSnapshot
    findings: tuple[Finding, ...]
    withdrawn: tuple[WithdrawnFinding, ...] = ()
    gaps: tuple[GapItem, ...]
    summary: DossierSummary
    methodology: tuple[str, ...]


# Evidence the engine cannot derive: the tenant attests it, with an optional reference.
_ATTESTED: Final[dict[Framework, tuple[tuple[str, str, str, str], ...]]] = {
    Framework.EU_CRA_ART14: (
        (
            "cra_cvd_policy",
            "Coordinated vulnerability disclosure policy",
            "CRA Annex I, Part II(5)",
            CRA_REGULATION_URL,
        ),
        (
            "cra_vulnerability_contact",
            "Contact address for reporting vulnerabilities",
            "CRA Annex I, Part II(6)",
            CRA_REGULATION_URL,
        ),
        (
            "cra_secure_updates",
            "Secure, timely and free distribution of security updates",
            "CRA Annex I, Part II(7)-(8)",
            CRA_REGULATION_URL,
        ),
        (
            "cra_technical_documentation",
            "Technical documentation",
            "CRA Annex VII",
            CRA_REGULATION_URL,
        ),
    ),
    Framework.FEDRAMP_CR26_VDR: (
        (
            "fedramp_persistent_detection",
            "Persistent vulnerability detection",
            "VDR-CSO-DET",
            FEDRAMP_RULES_URL,
        ),
        (
            "fedramp_tracking_response",
            "Tracking, evaluation, mitigation and remediation process",
            "VDR-CSO-RES",
            FEDRAMP_RULES_URL,
        ),
    ),
    Framework.MEDTECH_POSTMARKET: (
        (
            "fda_no_serious_adverse_events",
            "No known serious adverse events or deaths associated with the vulnerabilities",
            "FDA guidance §VII.B condition (1)",
            FDA_GUIDANCE_URL,
        ),
        (
            "fda_isao_participation",
            "Active ISAO membership, with customer communications shared",
            "FDA guidance §VII.B condition (4)",
            FDA_GUIDANCE_URL,
        ),
    ),
}
# Derived timeliness checks: (artifact id, title, rule ref, tier ids, overdue status).
_TIMELINESS: Final[
    dict[Framework, tuple[tuple[str, str, str, tuple[str, ...], GapStatus], ...]]
] = {
    Framework.EU_CRA_ART14: (
        (
            "cra_reports_on_time",
            "Article 14 notifications within their deadlines",
            "CRA Art. 14(2)",
            ("cra_early_warning", "cra_notification", "cra_final_report"),
            GapStatus.MISSING,
        ),
    ),
    Framework.FEDRAMP_CR26_VDR: (
        (
            "fedramp_evaluations_on_time",
            "Vulnerabilities evaluated in time",
            "VER-TFR-EVU",
            ("fedramp_evaluate",),
            GapStatus.MISSING,
        ),
        (
            "fedramp_within_timeframes",
            "Mitigation, remediation and KEV due dates met",
            "VDR-TFR-PVR, VDR-TFR-KEV",
            ("fedramp_mitigate", "fedramp_kev"),
            GapStatus.MISSING,
        ),
        (
            "fedramp_no_accepted",
            "No vulnerability past the 192-day accepted threshold",
            "VER-TFR-MAV",
            ("fedramp_accepted",),
            GapStatus.PARTIAL,
        ),
    ),
    Framework.MEDTECH_POSTMARKET: (
        (
            "fda_actions_on_time",
            "Customer communication (30 d) and fix (60 d) in time",
            "FDA guidance §VII.B (2)-(3)",
            ("fda_customer_communication", "fda_fix_distributed"),
            GapStatus.MISSING,
        ),
    ),
}


def attested_artifact_ids(framework: Framework) -> frozenset[str]:
    return frozenset(item[0] for item in _ATTESTED[framework])


def build_dossier(
    *,
    organization_id: UUID,
    watchlist_id: str,
    profile: FrameworkProfile,
    sbom: Sbom,
    lookup: AdvisoryLookup,
    ledger: Mapping[str, StoredFinding],
    evidence: Mapping[str, EvidenceAttestation],
    now: datetime,
    previous: ComplianceDossier | None = None,
) -> ComplianceDossier:
    """Build one dossier. `previous` (this watchlist's last dossier) dates each clock's revision."""
    unknown = sorted(set(evidence) - attested_artifact_ids(profile.framework))
    if unknown:
        raise ComplianceInputError(f"Unknown evidence artifacts: {', '.join(unknown)}")

    first_component: dict[str, SbomComponent] = {}
    for component in sbom.components:
        purl = query_purl(component)
        if purl is not None:
            first_component.setdefault(purl, component)

    before = _clocks_by_key(previous)
    findings: list[Finding] = []
    for match in lookup.matches:
        fid = finding_id(match.component_purl, match.advisory.advisory_id)
        stored = ledger[fid]
        detected = effective_detection(stored.first_detected_at, stored.evaluation)
        clocks = compute_clocks(profile, match.advisory, detected, stored.evaluation)
        findings.append(
            Finding(
                finding_id=fid,
                component_purl=match.component_purl,
                component=first_component[match.component_purl],
                advisory=match.advisory,
                detected_at=detected,
                evaluation=stored.evaluation,
                clocks=tuple(_dated(c, before.get((fid, c.tier_id)), now) for c in clocks),
            )
        )
    findings.sort(key=lambda f: _urgency_key(f))
    withdrawn = _withdrawn(previous, {f.finding_id for f in findings})

    queryable = sum(1 for c in sbom.components if query_purl(c) is not None)
    sbom_info = SbomInfo(
        format=sbom.format.value,
        spec_version=sbom.spec_version,
        document_sha256=sbom.document_sha256,
        components_total=len(sbom.components),
        components_queryable=queryable,
        unique_purls=len(first_component),
    )
    return ComplianceDossier(
        organization_id=organization_id,
        watchlist_id=watchlist_id,
        generated_at=now,
        profile=profile,
        sbom=sbom_info,
        sources=lookup.sources,
        findings=tuple(findings),
        withdrawn=withdrawn,
        gaps=_gaps(profile, sbom_info, findings, evidence, now),
        summary=_summary(findings, withdrawn, now),
        methodology=_methodology(profile, sbom_info, lookup.sources, withdrawn, now),
    )


def _withdrawn(
    previous: ComplianceDossier | None, current_ids: set[str]
) -> tuple[WithdrawnFinding, ...]:
    """Findings in the previous dossier that the current compile no longer produces."""
    if previous is None:
        return ()
    gone = [f for f in previous.findings if f.finding_id not in current_ids]
    withdrawn = [
        WithdrawnFinding(
            finding_id=f.finding_id,
            component_purl=f.component_purl,
            advisory_id=f.advisory.advisory_id,
            advisory_summary=f.advisory.summary,
            severity=f.advisory.severity.value,
            last_seen_at=previous.generated_at,
            open_obligations=tuple(
                c.tier_id for c in f.clocks if c.deadline_at is not None and c.completed_at is None
            ),
        )
        for f in gone
    ]
    # Those with unmet obligations first, then by advisory id for a stable order.
    withdrawn.sort(key=lambda w: (not w.open_obligations, w.advisory_id, w.component_purl))
    return tuple(withdrawn)


def _clocks_by_key(dossier: ComplianceDossier | None) -> dict[tuple[str, str], SlaClock]:
    if dossier is None:
        return {}
    return {(f.finding_id, c.tier_id): c for f in dossier.findings for c in f.clocks}


def _dated(clock: SlaClock, before: SlaClock | None, now: datetime) -> SlaClock:
    unchanged = before is not None and before.revised_at is not None and before.same_timing(clock)
    revised = before.revised_at if unchanged and before is not None else now
    return clock.model_copy(update={"revised_at": revised})


def canonical_bytes(dossier: ComplianceDossier) -> bytes:
    payload = dossier.model_dump(mode="json")
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_dossier(data: bytes) -> ComplianceDossier:
    return ComplianceDossier.model_validate_json(data)


def _urgency_key(finding: Finding) -> tuple[str, int, str, str]:
    deadlines = [c.deadline_at.isoformat() for c in finding.clocks if c.deadline_at is not None]
    return (
        min(deadlines) if deadlines else "9999",
        SEVERITY_RANK[finding.advisory.severity],
        finding.component_purl,
        finding.advisory.advisory_id,
    )


def _summary(
    findings: Sequence[Finding], withdrawn: Sequence[WithdrawnFinding], now: datetime
) -> DossierSummary:
    severities = Counter(f.advisory.severity.value for f in findings)
    states = Counter(state_at(clock, now).value for f in findings for clock in f.clocks)
    return DossierSummary(
        findings_total=len(findings),
        kev_findings=sum(1 for f in findings if f.advisory.kev is not None),
        by_severity={s.value: severities.get(s.value, 0) for s in Severity},
        clocks_by_state={s.value: states.get(s.value, 0) for s in ClockState},
        withdrawn_total=len(withdrawn),
        withdrawn_with_open_obligations=sum(1 for w in withdrawn if w.open_obligations),
    )


def _gaps(
    profile: FrameworkProfile,
    sbom: SbomInfo,
    findings: Sequence[Finding],
    evidence: Mapping[str, EvidenceAttestation],
    now: datetime,
) -> tuple[GapItem, ...]:
    is_cra = profile.framework is Framework.EU_CRA_ART14
    sbom_ref = "CRA Annex I, Part II(1)" if is_cra else "Component inventory"
    sbom_url = CRA_REGULATION_URL if is_cra else profile.citation_url
    if sbom.components_total == 0 or sbom.components_queryable == 0:
        identity, identity_detail = GapStatus.MISSING, "No component has a versioned purl"
    elif sbom.components_queryable < sbom.components_total:
        identity = GapStatus.PARTIAL
        identity_detail = (
            f"{sbom.components_queryable} of {sbom.components_total} components have a "
            "versioned purl; the rest cannot be matched to advisories"
        )
    else:
        identity, identity_detail = GapStatus.PRESENT, "Every component has a versioned purl"
    items = [
        GapItem(
            artifact_id="sbom_machine_readable",
            title="Machine-readable SBOM",
            rule_ref=sbom_ref,
            citation_url=sbom_url,
            source=GapSource.DERIVED,
            status=GapStatus.PRESENT,
            detail=f"{sbom.format} {sbom.spec_version}, sha256 {sbom.document_sha256[:12]}…",
        ),
        GapItem(
            artifact_id="sbom_component_identity",
            title="Components identifiable by package URL",
            rule_ref=sbom_ref,
            citation_url=sbom_url,
            source=GapSource.DERIVED,
            status=identity,
            detail=identity_detail,
        ),
    ]
    for artifact_id, title, ref, tier_ids, overdue_status in _TIMELINESS[profile.framework]:
        status, detail = _timeliness(findings, frozenset(tier_ids), overdue_status, now)
        items.append(
            GapItem(
                artifact_id=artifact_id,
                title=title,
                rule_ref=ref,
                citation_url=profile.tiers[0].citation_url,
                source=GapSource.DERIVED,
                status=status,
                detail=detail,
            )
        )
    for artifact_id, title, ref, url in _ATTESTED[profile.framework]:
        attestation = evidence.get(artifact_id)
        if attestation is None:
            status, detail = GapStatus.MISSING, "Not attested"
        elif attestation.present:
            status = GapStatus.PRESENT
            detail = f"Attested: {attestation.reference}" if attestation.reference else "Attested"
        else:
            status, detail = GapStatus.MISSING, "Attested as absent"
        items.append(
            GapItem(
                artifact_id=artifact_id,
                title=title,
                rule_ref=ref,
                citation_url=url,
                source=GapSource.ATTESTED,
                status=status,
                detail=detail,
            )
        )
    return tuple(items)


def _timeliness(
    findings: Sequence[Finding],
    tier_ids: frozenset[str],
    overdue_status: GapStatus,
    now: datetime,
) -> tuple[GapStatus, str]:
    states = Counter(
        state_at(clock, now) for f in findings for clock in f.clocks if clock.tier_id in tier_ids
    )
    if not states:
        return GapStatus.PRESENT, "No obligations of this kind apply to current findings"
    overdue, late = states[ClockState.OVERDUE], states[ClockState.MET_LATE]
    if overdue:
        return overdue_status, f"{overdue} overdue, {late} completed late"
    if late:
        return GapStatus.PARTIAL, f"{late} completed after the deadline"
    waiting = states[ClockState.CLOCK_NOT_STARTED]
    suffix = f"; {waiting} awaiting operator input" if waiting else ""
    return GapStatus.PRESENT, f"No obligation is overdue{suffix}"


def _methodology(
    profile: FrameworkProfile,
    sbom: SbomInfo,
    sources: SourceSnapshot,
    withdrawn: Sequence[WithdrawnFinding],
    now: datetime,
) -> tuple[str, ...]:
    notes = [
        "Read-only: the only inputs were the submitted SBOM (sha256 "
        f"{sbom.document_sha256}) and the public OSV.dev and CISA KEV feeds. No system was "
        "scanned or probed.",
        "'Actively exploited' means listed in the CISA KEV catalog (version "
        f"{sources.kev_catalog_version}) or recorded by the operator as actively_exploited. "
        "Exploitation that is neither cannot be seen by this engine. Obligations that exist "
        "only because of exploitation start when it became known: a KEV listing from 00:00 UTC "
        "on its dateAdded, an operator record from exploitation_known_at or else detection.",
        "Deadlines apply the profile embedded in this document. Tiers with verified=false are "
        f"defaults checked against the cited sources on {DEFAULTS_CHECKED_ON}; the deploying "
        "organization must confirm them before an audit relies on them.",
        "Clock states and counts are as of generated_at. "
        f"{sbom.components_total - sbom.components_queryable} component(s) without a versioned "
        "purl could not be matched to advisories.",
    ]
    if profile.framework is Framework.FEDRAMP_CR26_VDR:
        notes.append(
            "CR26 timeframes run from the provider's evaluation (PAIN, internet reachability, "
            "likely exploitability). Unevaluated findings show only the evaluation clock."
        )
    if withdrawn:
        open_count = sum(1 for w in withdrawn if w.open_obligations)
        notes.append(
            f"{len(withdrawn)} finding(s) tracked in the previous dossier are absent from the "
            f"current SBOM and feeds; {open_count} had unmet obligations when last seen. "
            "Removing a component does not end an obligation; see the withdrawn section."
        )
    if profile.in_force_from is not None and now.date() < profile.in_force_from:
        notes.append(f"The profile is not in force until {profile.in_force_from.isoformat()}.")
    if sources.kev_stale:
        notes.append("The KEV catalog was served from cache because CISA was unreachable.")
    return tuple(notes)
