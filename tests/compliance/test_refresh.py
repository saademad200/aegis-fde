"""Unattended re-checks (ADR-015): replay stored sources, yield to uploads, date revisions."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import pytest
from compliance_data import OSV_BY_PURL, cyclonedx_sbom, kev_catalog
from fastapi.testclient import TestClient
from pydantic import ValidationError

from aegis.adapters.advisory_feeds import InMemoryAdvisoryFeed, UnavailableAdvisoryFeed
from aegis.adapters.compliance_store import InMemoryComplianceRepository
from aegis.agents.compliance_compiler import (
    ComplianceCompiler,
    DossierRequest,
    load_verified_dossier,
)
from aegis.agents.compliance_refresh import ComplianceRefresher, RefreshReport
from aegis.bootstrap import build_compliance_refresher, build_container
from aegis.config import Settings
from aegis.domain.compliance.clock import ClockState
from aegis.domain.compliance.countdown import countdown_report
from aegis.domain.compliance.dossier import EvidenceAttestation
from aegis.domain.compliance.profiles import ClockBasis, Framework
from aegis.domain.compliance.watchlist import RefreshCandidate
from aegis.domain.models import TenantId
from aegis.protocols.compliance_console import recheck_note
from aegis.protocols.rest_api import create_app
from aegis.worker import run_compliance_refresh_forever

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
UPLOADED = NOW - timedelta(days=2)
TENANTS = tuple(
    TenantId(UUID(f"00000000-0000-4000-8000-0000000000{n}")) for n in ("a1", "b2", "c3")
)
EXAMPLE_CVE = "CVE-2026-0001"  # KEV-listed on 2026-12-08 in the full catalog
CRA = ("cra_early_warning", "cra_notification", "cra_final_report")


def _settings(**overrides: Any) -> Settings:
    return Settings(_env_file=None, **overrides)  # type: ignore[call-arg]


def _kev_before_listing() -> dict[str, Any]:
    catalog = kev_catalog(UPLOADED.date())
    catalog["vulnerabilities"] = [
        v for v in catalog["vulnerabilities"] if v["cveID"] != EXAMPLE_CVE
    ]
    return catalog


def _compiler(
    repo: InMemoryComplianceRepository, at: datetime, kev: dict[str, Any] | None = None
) -> ComplianceCompiler:
    feed = InMemoryAdvisoryFeed(OSV_BY_PURL, kev or kev_catalog(NOW.date()), clock=lambda: at)
    return ComplianceCompiler(feed, repo, clock=lambda: at)


def _request(watchlist: str = "gateway") -> DossierRequest:
    return DossierRequest(watchlist, Framework.EU_CRA_ART14, None, cyclonedx_sbom())


def _refresher(
    repo: InMemoryComplianceRepository, *, batch: int = 10, per_tenant: int = 3
) -> ComplianceRefresher:
    return ComplianceRefresher(
        _compiler(repo, NOW),
        repo,
        max_age=timedelta(hours=6),
        batch=batch,
        per_tenant=per_tenant,
        clock=lambda: NOW,
    )


async def test_a_new_kev_listing_reaches_the_dossier_without_a_new_upload() -> None:
    repo = InMemoryComplianceRepository()
    tenant = TENANTS[0]
    upload = await _compiler(repo, UPLOADED, _kev_before_listing()).compile(tenant, _request())
    assert all(
        f.clocks == () for f in upload.dossier.findings if f.advisory.advisory_id == EXAMPLE_CVE
    )

    report = await _refresher(repo).run_once()
    assert report == RefreshReport(checked=1, refreshed=1)
    found = await load_verified_dossier(repo, tenant, "gateway")
    assert found is not None
    dossier, stored = found
    assert repo.log[-1] == (tenant.value, "gateway", stored.dossier_sha256, "refresh")

    example = next(f for f in dossier.findings if f.advisory.advisory_id == EXAMPLE_CVE)
    clocks = {c.tier_id: c for c in example.clocks}
    assert tuple(clocks) == CRA
    warning = clocks["cra_early_warning"]
    listed = datetime(2026, 12, 8, tzinfo=UTC)  # after detection, so awareness is the listing
    assert (warning.basis, warning.basis_at, warning.revised_at) == (
        ClockBasis.EXPLOITATION_KNOWN,
        listed,
        NOW,
    )

    # A poller that last looked after the listing but before the re-check still hears of it.
    since = listed + timedelta(hours=6)
    deltas = countdown_report(dossier, stored.dossier_sha256, since=since, now=NOW).deltas
    new = {d.tier_id: d for d in deltas if d.advisory_id == EXAMPLE_CVE}
    assert {tier: (d.previous, d.current) for tier, d in new.items()} == {
        "cra_early_warning": (None, ClockState.OVERDUE),
        "cra_notification": (None, ClockState.DUE_SOON),
        "cra_final_report": (None, ClockState.CLOCK_NOT_STARTED),
    }
    # Clocks the upload already had keep their dates, so their deltas stay state-to-state.
    old = [d for d in deltas if d.advisory_id != EXAMPLE_CVE]
    assert old and all(d.previous is not None for d in old)


async def test_an_unchanged_recheck_keeps_every_revision_date() -> None:
    repo = InMemoryComplianceRepository()
    tenant = TENANTS[0]
    upload = await _compiler(repo, UPLOADED).compile(tenant, _request())
    assert await _refresher(repo).run_once() == RefreshReport(checked=1, refreshed=1)
    found = await load_verified_dossier(repo, tenant, "gateway")
    assert found is not None
    clocks = [c for f in found[0].findings for c in f.clocks]
    assert clocks and all(c.revised_at == UPLOADED for c in clocks)
    assert [c.revised_at for f in upload.dossier.findings for c in f.clocks] == [
        c.revised_at for c in clocks
    ]


async def test_a_recheck_yields_to_an_upload_that_landed_while_it_ran() -> None:
    repo = InMemoryComplianceRepository()
    tenant = TENANTS[0]
    await _compiler(repo, UPLOADED).compile(tenant, _request())
    (candidate,) = await repo.refresh_candidates(tenant, generated_before=NOW, limit=5)
    newer = await _compiler(repo, NOW - timedelta(hours=1)).compile(tenant, _request())

    assert await _compiler(repo, NOW).refresh(tenant, candidate) is None
    found = await load_verified_dossier(repo, tenant, "gateway")
    assert found is not None and found[1].dossier_sha256 == newer.dossier_sha256
    assert [entry[3] for entry in repo.log] == ["upload", "upload"]


async def test_passes_are_paced_and_rotate_across_tenants() -> None:
    repo = InMemoryComplianceRepository()
    for tenant in TENANTS:
        for watchlist in ("w1", "w2"):
            await _compiler(repo, UPLOADED).compile(tenant, _request(watchlist))
    refresher = _refresher(repo, batch=3, per_tenant=2)

    def refreshed_by_tenant() -> list[int]:
        return [
            sum(1 for org, _, _, origin in repo.log if org == t.value and origin == "refresh")
            for t in TENANTS
        ]

    assert (await refresher.run_once()).refreshed == 3
    assert refreshed_by_tenant() == [2, 1, 0]
    assert (await refresher.run_once()).refreshed == 3  # starts from the second tenant
    assert refreshed_by_tenant() == [2, 2, 2]
    assert await refresher.run_once() == RefreshReport()  # nothing is due any more


async def test_a_feed_outage_ends_the_pass_and_writes_nothing() -> None:
    repo = InMemoryComplianceRepository()
    for watchlist in ("w1", "w2"):
        await _compiler(repo, UPLOADED).compile(TENANTS[0], _request(watchlist))
    compiler = ComplianceCompiler(UnavailableAdvisoryFeed(), repo, clock=lambda: NOW)
    refresher = ComplianceRefresher(
        compiler, repo, max_age=timedelta(hours=6), batch=10, clock=lambda: NOW
    )
    assert await refresher.run_once() == RefreshReport(checked=1, feed_unavailable=True)
    assert [entry[3] for entry in repo.log] == ["upload", "upload"]


async def test_a_source_this_code_no_longer_accepts_is_skipped_not_fatal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = InMemoryComplianceRepository()
    await _compiler(repo, UPLOADED).compile(TENANTS[0], _request())
    (good,) = await repo.refresh_candidates(TENANTS[0], generated_before=NOW, limit=5)
    attested = EvidenceAttestation(present=True, reference="policy v1")
    stale = RefreshCandidate(
        "retired",
        source=type(good.source)(
            good.source.framework, None, good.source.sbom, {"retired_artifact": attested}
        ),
        revision=1,
        generated_at=UPLOADED,
    )

    async def candidates(*_: object, **__: object) -> Sequence[RefreshCandidate]:
        return [stale, good]

    monkeypatch.setattr(repo, "refresh_candidates", candidates)
    assert await _refresher(repo).run_once() == RefreshReport(checked=2, refreshed=1, failed=1)


def test_settings_bound_the_recheck_interval() -> None:
    compiler = ComplianceCompiler(UnavailableAdvisoryFeed(), InMemoryComplianceRepository())
    repo = InMemoryComplianceRepository()
    assert build_compliance_refresher(_settings(), compiler, repo) is not None
    off = _settings(compliance_refresh_interval_s=0)
    assert build_compliance_refresher(off, compiler, repo) is None
    no_feed = _settings(advisory_feed="disabled")
    assert build_compliance_refresher(no_feed, compiler, repo) is None
    with pytest.raises(ValidationError, match="at least 900"):
        _settings(compliance_refresh_interval_s=600)


async def test_the_refresh_loop_survives_a_failed_pass_and_stops_on_request() -> None:
    stop = asyncio.Event()
    passes: list[int] = []

    class FlakyRefresher:
        async def run_once(self) -> RefreshReport:
            passes.append(1)
            if len(passes) == 1:
                raise RuntimeError("database blip")
            stop.set()
            return RefreshReport(checked=1, refreshed=1)

    await asyncio.wait_for(
        run_compliance_refresh_forever(
            FlakyRefresher(),  # type: ignore[arg-type]
            stop=stop,
            check_every_s=0.01,
        ),
        timeout=5,
    )
    assert len(passes) == 2


def test_console_states_the_recheck_cadence_when_rechecks_run() -> None:
    on = build_container(_settings(worker_enabled=True, compliance_refresh_interval_s=4 * 3600))
    assert recheck_note(on) == (
        "Re-checked against OSV and KEV every 4 h; deadlines move only earlier."
    )
    odd = build_container(_settings(worker_enabled=True, compliance_refresh_interval_s=1800))
    assert "every 30 min" in recheck_note(odd)
    assert recheck_note(build_container(_settings())).startswith("Automatic re-checks are off")


def test_the_app_lifespan_runs_rechecks_beside_the_outbox_worker() -> None:
    ran = threading.Event()

    class RecordingRefresher:
        async def run_once(self) -> RefreshReport:
            ran.set()
            return RefreshReport()

    base = build_container(_settings(worker_enabled=True))
    ctr = replace(base, compliance_refresher=RecordingRefresher())  # type: ignore[arg-type]
    with TestClient(create_app(ctr)):
        assert ran.wait(timeout=5), "the re-check loop never ran"
