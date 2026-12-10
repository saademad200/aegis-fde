from __future__ import annotations

import hashlib
import io
import json
import zipfile
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from compliance_data import (
    EXAMPLE_PURL,
    HOSTILE_SUMMARY,
    LOG4J_PURL,
    OSV_BY_PURL,
    cyclonedx_sbom,
    kev_catalog,
)

from aegis.adapters.advisory_feeds import InMemoryAdvisoryFeed, UnavailableAdvisoryFeed
from aegis.adapters.compliance_store import InMemoryComplianceRepository
from aegis.agents.compliance_compiler import (
    CompiledDossier,
    ComplianceCompiler,
    DossierRequest,
    load_verified_dossier,
)
from aegis.domain.compliance.clock import ClockState, FindingEvaluation, finding_id
from aegis.domain.compliance.countdown import URGENCY_ORDER, clock_rows, countdown_report
from aegis.domain.compliance.dossier import (
    EvidenceAttestation,
    GapStatus,
    canonical_bytes,
    load_dossier,
    sha256_hex,
)
from aegis.domain.compliance.export import build_evidence_zip, render_markdown
from aegis.domain.compliance.ledger import (
    FindingObservation,
    StoredFinding,
    plan_upserts,
    related_ids,
)
from aegis.domain.compliance.profiles import FedrampClass, Framework
from aegis.domain.errors import (
    AdvisoryFeedUnavailableError,
    ComplianceInputError,
    SecurityViolationError,
)
from aegis.domain.models import TenantId

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
TENANT = TenantId(UUID("00000000-0000-4000-8000-0000000000aa"))


def _feed() -> InMemoryAdvisoryFeed:
    return InMemoryAdvisoryFeed(OSV_BY_PURL, kev_catalog(NOW.date()), clock=lambda: NOW)


def _compiler(
    repo: InMemoryComplianceRepository, at: datetime = NOW, feed: object | None = None
) -> ComplianceCompiler:
    return ComplianceCompiler(feed or _feed(), repo, clock=lambda: at)  # type: ignore[arg-type]


def _request(framework: Framework = Framework.MEDTECH_POSTMARKET, **kw: object) -> DossierRequest:
    fields: dict[str, object] = {
        "watchlist_id": "pump-gateway",
        "framework": framework,
        "fedramp_class": None,
        "sbom_json": cyclonedx_sbom(),
    }
    fields.update(kw)
    return DossierRequest(**fields)  # type: ignore[arg-type]


async def _compile(
    repo: InMemoryComplianceRepository | None = None, at: datetime = NOW, **kw: object
) -> CompiledDossier:
    return await _compiler(repo or InMemoryComplianceRepository(), at).compile(
        TENANT, _request(**kw)
    )


# --------------------------------------------------------------------------- ledger merge
def _obs(
    fid: str, aliases: tuple[str, ...] = (), hint: datetime | None = None
) -> FindingObservation:
    return FindingObservation(fid, LOG4J_PURL, "CVE-2021-44228", aliases, hint, None)


def test_plan_upserts_takes_the_earliest_detection_and_never_a_later_one() -> None:
    earlier = NOW - timedelta(days=9)
    stored = StoredFinding("a" * 32, LOG4J_PURL, "CVE-2021-44228", earlier, None)
    (row,) = plan_upserts([_obs("a" * 32)], {"a" * 32: stored}, NOW)
    assert row.first_detected_at == earlier
    (fresh,) = plan_upserts([_obs("b" * 32, hint=NOW - timedelta(hours=2))], {}, NOW)
    assert fresh.first_detected_at == NOW - timedelta(hours=2)


def test_a_renamed_advisory_inherits_detection_and_evaluation_from_its_alias() -> None:
    old_id, new_id = (
        finding_id(LOG4J_PURL, "GHSA-jfh8-c2jp-5v3q"),
        finding_id(LOG4J_PURL, "CVE-2021-44228"),
    )
    evaluation = FindingEvaluation(advisory_id="GHSA-jfh8-c2jp-5v3q", component_purl=LOG4J_PURL)
    stored = StoredFinding(
        old_id, LOG4J_PURL, "GHSA-jfh8-c2jp-5v3q", NOW - timedelta(days=20), evaluation
    )
    observation = _obs(new_id, aliases=(old_id,))
    assert related_ids([observation]) == sorted([old_id, new_id])
    (row,) = plan_upserts([observation], {old_id: stored}, NOW)
    assert row.finding_id == new_id
    assert row.first_detected_at == NOW - timedelta(days=20)
    assert row.evaluation == evaluation


async def test_in_memory_repository_keeps_detection_and_latest_dossier() -> None:
    repo = InMemoryComplianceRepository()
    fid = "c" * 32
    first = await repo.observe_findings(TENANT, "w", [_obs(fid)], now=NOW - timedelta(days=2))
    again = await repo.observe_findings(TENANT, "w", [_obs(fid)], now=NOW)
    assert first[fid].first_detected_at == again[fid].first_detected_at == NOW - timedelta(days=2)
    other_tenant = TenantId(UUID(int=7))
    isolated = await repo.observe_findings(other_tenant, "w", [_obs(fid)], now=NOW)
    assert isolated[fid].first_detected_at == NOW


# --------------------------------------------------------------------------- compile
async def test_medtech_dossier_end_to_end() -> None:
    compiled = await _compile()
    dossier = compiled.dossier
    assert [(f.component_purl, f.advisory.advisory_id) for f in dossier.findings] == [
        (LOG4J_PURL, "CVE-2021-44228"),
        (EXAMPLE_PURL, "CVE-2026-0001"),
        (EXAMPLE_PURL, "GHSA-mmmm-nnnn-pppp"),  # no clock: sorts last
    ]
    assert dossier.summary.findings_total == 3
    assert dossier.summary.kev_findings == 2
    assert dossier.summary.by_severity["CRITICAL"] == 1
    assert dossier.summary.clocks_by_state["ON_TRACK"] == 4
    assert (dossier.sbom.components_total, dossier.sbom.components_queryable) == (4, 3)
    assert dossier.sbom.unique_purls == 3
    assert dossier.sources.purls_queried == 3
    gaps = {gap.artifact_id: gap for gap in dossier.gaps}
    assert gaps["sbom_machine_readable"].status is GapStatus.PRESENT
    assert gaps["sbom_component_identity"].status is GapStatus.PARTIAL
    assert gaps["fda_actions_on_time"].status is GapStatus.PRESENT
    assert gaps["fda_no_serious_adverse_events"].status is GapStatus.MISSING
    assert any("Read-only" in note for note in dossier.methodology)
    assert compiled.dossier_sha256 == hashlib.sha256(compiled.dossier_json).hexdigest()


async def test_dossier_bytes_are_canonical_and_reproducible() -> None:
    first, second = await _compile(), await _compile()
    assert first.dossier_json == second.dossier_json
    assert first.dossier_json == canonical_bytes(load_dossier(first.dossier_json))
    parsed = json.loads(first.dossier_json)
    recanonical = json.dumps(parsed, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert recanonical.encode() == first.dossier_json


async def test_recompiling_later_never_restarts_a_clock() -> None:
    repo = InMemoryComplianceRepository()
    first = await _compile(repo)
    later = await _compile(repo, at=NOW + timedelta(days=40))
    detected = {f.finding_id: f.detected_at for f in first.dossier.findings}
    assert {f.finding_id: f.detected_at for f in later.dossier.findings} == detected
    assert later.dossier.summary.clocks_by_state["OVERDUE"] == 2  # 30-day FDA clocks lapsed
    assert len(repo.log) == 2


async def test_evaluations_match_by_alias_and_unmatched_ones_are_reported() -> None:
    evaluations = (
        FindingEvaluation(
            advisory_id="GHSA-jfh8-c2jp-5v3q",  # alias of the canonical CVE id
            component_purl=LOG4J_PURL + "?type=jar",  # qualifiers normalize away
            detected_at=NOW - timedelta(days=65),
            completed={"fda_customer_communication": NOW - timedelta(days=40)},
        ),
        FindingEvaluation(advisory_id="CVE-2000-0001", component_purl=LOG4J_PURL),
    )
    compiled = await _compile(evaluations=evaluations)
    log4j = compiled.dossier.findings[0]
    assert log4j.detected_at == NOW - timedelta(days=65)
    clocks = {c.tier_id: c for c in log4j.clocks}
    assert clocks["fda_customer_communication"].completed_at == NOW - timedelta(days=40)
    assert compiled.unmatched_evaluations == (f"CVE-2000-0001 @ {LOG4J_PURL}",)
    gaps = {g.artifact_id: g for g in compiled.dossier.gaps}
    assert gaps["fda_actions_on_time"].status is GapStatus.MISSING  # 60-day fix lapsed
    assert gaps["fda_actions_on_time"].detail == "1 overdue, 0 completed late"


async def test_attested_evidence_and_input_errors() -> None:
    compiled = await _compile(
        framework=Framework.EU_CRA_ART14,
        evidence={"cra_cvd_policy": EvidenceAttestation(present=True, reference="SEC-POL-7")},
    )
    gaps = {g.artifact_id: g for g in compiled.dossier.gaps}
    assert gaps["cra_cvd_policy"].status is GapStatus.PRESENT
    assert gaps["cra_cvd_policy"].detail == "Attested: SEC-POL-7"
    assert gaps["cra_vulnerability_contact"].status is GapStatus.MISSING

    with pytest.raises(ComplianceInputError, match="Unknown evidence"):
        await _compile(evidence={"cra_cvd_policy": EvidenceAttestation(present=True)})
    duplicate = FindingEvaluation(advisory_id="CVE-2021-44228", component_purl=LOG4J_PURL)
    with pytest.raises(ComplianceInputError, match="Duplicate evaluation"):
        await _compile(evaluations=(duplicate, duplicate))
    with pytest.raises(ComplianceInputError, match="fedramp_class"):
        await _compile(framework=Framework.FEDRAMP_CR26_VDR)


async def test_fedramp_dossier_flags_the_overdue_kev_due_date() -> None:
    compiled = await _compile(framework=Framework.FEDRAMP_CR26_VDR, fedramp_class=FedrampClass.B)
    gaps = {g.artifact_id: g for g in compiled.dossier.gaps}
    assert gaps["fedramp_within_timeframes"].status is GapStatus.MISSING
    assert "1 overdue" in gaps["fedramp_within_timeframes"].detail
    assert gaps["fedramp_evaluations_on_time"].status is GapStatus.PRESENT
    assert any("CR26 timeframes" in note for note in compiled.dossier.methodology)


async def test_feed_outage_fails_closed_and_writes_nothing() -> None:
    repo = InMemoryComplianceRepository()
    with pytest.raises(AdvisoryFeedUnavailableError):
        await _compiler(repo, feed=UnavailableAdvisoryFeed()).compile(TENANT, _request())
    assert await repo.list_watchlists(TENANT) == []
    assert repo.log == []


async def test_bad_input_is_rejected_before_any_feed_call() -> None:
    feed = _feed()
    future = FindingEvaluation(
        advisory_id="CVE-2021-44228", component_purl=LOG4J_PURL, detected_at=NOW + timedelta(days=1)
    )
    unknown = {"cra_cvd_policy": EvidenceAttestation(present=True)}  # a CRA id, MedTech watchlist
    bad = (_request(sbom_json="{}"), _request(evaluations=(future,)), _request(evidence=unknown))
    for request in bad:
        with pytest.raises(ComplianceInputError):
            await _compiler(InMemoryComplianceRepository(), feed=feed).compile(TENANT, request)
    assert feed.calls == []


async def test_tampered_stored_dossier_is_refused() -> None:
    repo = InMemoryComplianceRepository()
    await _compile(repo)
    found = await load_verified_dossier(repo, TENANT, "pump-gateway")
    assert found is not None
    stored = found[1]
    key = (TENANT.value, "pump-gateway")
    tampered = replace(stored, dossier_json=stored.dossier_json.replace(b"CRITICAL", b"LOW"))
    repo._dossiers[key] = (tampered, repo._dossiers[key][1])
    with pytest.raises(SecurityViolationError):
        await load_verified_dossier(repo, TENANT, "pump-gateway")
    assert await load_verified_dossier(repo, TENANT, "unknown") is None


# --------------------------------------------------------------------------- exports
async def test_markdown_export_escapes_untrusted_advisory_text() -> None:
    compiled = await _compile()
    markdown = render_markdown(compiled.dossier, compiled.dossier_sha256)
    assert "<script>" not in markdown
    assert "&lt;script&gt;" in markdown
    assert r"\[link\](javascript:alert(1))" in markdown
    assert compiled.dossier_sha256 in markdown
    assert "https://osv.dev/vulnerability/GHSA-jfh8-c2jp-5v3q" in markdown
    assert HOSTILE_SUMMARY not in markdown


async def test_evidence_zip_is_byte_deterministic_and_self_verifying() -> None:
    compiled = await _compile()
    markdown = render_markdown(compiled.dossier, compiled.dossier_sha256).encode()
    archive = build_evidence_zip(compiled.dossier_json, markdown)
    assert archive == build_evidence_zip(compiled.dossier_json, markdown)
    with zipfile.ZipFile(io.BytesIO(archive)) as zf:
        assert zf.namelist() == ["SHA256SUMS", "dossier.json", "dossier.md"]
        for info in zf.infolist():
            assert info.date_time == (1980, 1, 1, 0, 0, 0)
            assert info.compress_type == zipfile.ZIP_STORED
        assert zf.read("dossier.json") == compiled.dossier_json
        sums = zf.read("SHA256SUMS").decode()
        for line in sums.splitlines():
            digest, name = line.split("  ")
            assert sha256_hex(zf.read(name)) == digest
    assert f"{compiled.dossier_sha256}  dossier.json" in sums


# --------------------------------------------------------------------------- countdowns
async def test_countdown_deltas_are_a_pure_function_of_time() -> None:
    compiled = await _compile(framework=Framework.EU_CRA_ART14)
    dossier = compiled.dossier
    later = NOW + timedelta(hours=30)
    report = countdown_report(dossier, compiled.dossier_sha256, since=None, now=later)
    assert report == countdown_report(dossier, compiled.dossier_sha256, since=NOW, now=later)
    changes = {(d.advisory_id, d.tier_id): (d.previous, d.current) for d in report.deltas}
    assert changes[("CVE-2026-0001", "cra_early_warning")] == (
        ClockState.DUE_SOON,
        ClockState.OVERDUE,
    )
    assert ("CVE-2026-0001", "cra_notification") not in changes  # due soon throughout
    assert report.counts["OVERDUE"] == 2  # early warning for both KEV-listed findings
    assert report.clocks[0].state is ClockState.OVERDUE
    assert countdown_report(dossier, "x", since=later, now=later).deltas == ()
    with pytest.raises(ComplianceInputError, match="future"):
        countdown_report(dossier, "x", since=later, now=NOW)


async def test_clock_rows_sort_most_urgent_first() -> None:
    compiled = await _compile(framework=Framework.FEDRAMP_CR26_VDR, fedramp_class=FedrampClass.C)
    rows = clock_rows(compiled.dossier, NOW)
    order = [r.state for r in rows]
    assert order[0] is ClockState.OVERDUE
    assert order == sorted(order, key=URGENCY_ORDER.index)


def _sbom_without_log4j() -> str:
    full = json.loads(cyclonedx_sbom())
    full["components"] = [c for c in full["components"] if c.get("bom-ref") != "log4j"]
    return json.dumps(full)


async def test_removing_a_component_records_its_obligations_as_withdrawn_not_silent() -> None:
    repo = InMemoryComplianceRepository()
    first = await _compile(repo, framework=Framework.MEDTECH_POSTMARKET)
    log4j = next(f for f in first.dossier.findings if f.component_purl == LOG4J_PURL)
    assert log4j.clocks  # KEV + CRITICAL: FDA clocks run from detection

    # The next upload drops log4j. Its obligations must not vanish quietly.
    second = await _compile(
        repo, framework=Framework.MEDTECH_POSTMARKET, sbom_json=_sbom_without_log4j()
    )
    assert all(f.component_purl != LOG4J_PURL for f in second.dossier.findings)
    withdrawn = {w.finding_id: w for w in second.dossier.withdrawn}
    assert log4j.finding_id in withdrawn
    gone = withdrawn[log4j.finding_id]
    assert gone.component_purl == LOG4J_PURL
    assert gone.last_seen_at == first.dossier.generated_at
    assert set(gone.open_obligations) == {c.tier_id for c in log4j.clocks}
    assert second.dossier.summary.withdrawn_with_open_obligations == 1
    assert any("absent from the" in note for note in second.dossier.methodology)
    assert "Withdrawn findings" in render_markdown(second.dossier, second.dossier_sha256)

    # Re-uploading the same reduced SBOM does not re-report an already-withdrawn finding.
    third = await _compile(
        repo, framework=Framework.MEDTECH_POSTMARKET, sbom_json=_sbom_without_log4j()
    )
    assert third.dossier.withdrawn == ()
