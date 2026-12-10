"""Migrations 005-006 proven live: isolation, never-later detection, append-only log, re-checks."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import UUID

import psycopg
import pytest
from pg_support import PgDatabase

from aegis.adapters.advisory_feeds import InMemoryAdvisoryFeed
from aegis.adapters.compliance_store import PostgresComplianceRepository
from aegis.adapters.postgres_store import AppPool, tenant_transaction
from aegis.agents.compliance_compiler import (
    ComplianceCompiler,
    DossierRequest,
    load_verified_dossier,
)
from aegis.domain.compliance.clock import FindingEvaluation, finding_id
from aegis.domain.compliance.ledger import FindingObservation, StoredDossier
from aegis.domain.compliance.profiles import Framework
from aegis.domain.compliance.sbom import Sbom, SbomFormat
from aegis.domain.compliance.watchlist import WatchlistSource
from aegis.domain.models import TenantId

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
PURL = "pkg:pypi/examplelib@1.0.0"
TABLES = ("compliance_findings", "compliance_watchlists", "compliance_dossier_log")
SHA = "a" * 64
SOURCE = WatchlistSource(
    framework=Framework.EU_CRA_ART14,
    fedramp_class=None,
    sbom=Sbom(format=SbomFormat.CYCLONEDX, spec_version="1.6", document_sha256=SHA, components=()),
    evidence={},
)
KEV_EMPTY = {  # KEV before CVE-2026-0001 was added (the parser refuses an empty catalog)
    "catalogVersion": "2026.12.08",
    "dateReleased": "2026-12-08T00:00:00Z",
    "vulnerabilities": [{"cveID": "CVE-2020-0001", "dateAdded": "2020-01-01"}],
}
KEV_LISTED = {
    "catalogVersion": "2026.12.09",
    "dateReleased": "2026-12-09T00:00:00Z",
    "vulnerabilities": [
        {"cveID": "CVE-2026-0001", "dateAdded": "2026-12-08", "dueDate": "2026-12-22"}
    ],
}
OSV = {
    PURL: [
        {
            "id": "GHSA-aaaa-bbbb-cccc",
            "aliases": ["CVE-2026-0001"],
            "summary": "Unsafe deserialization… in examplelib",
        }
    ]
}
SBOM = (
    '{"bomFormat":"CycloneDX","specVersion":"1.6","components":'
    '[{"name":"examplelib","version":"1.0.0","purl":"pkg:pypi/examplelib@1.0.0"}]}'
)


def _observation(
    advisory: str, aliases: tuple[str, ...] = (), evaluation: FindingEvaluation | None = None
) -> FindingObservation:
    return FindingObservation(
        finding_id=finding_id(PURL, advisory),
        component_purl=PURL,
        advisory_id=advisory,
        alias_finding_ids=tuple(finding_id(PURL, a) for a in aliases),
        detected_hint=None,
        evaluation=evaluation,
    )


def _dossier(watchlist: str, at: datetime, sha: str = SHA) -> StoredDossier:
    return StoredDossier(watchlist, "EU_CRA_ART14", '{"k":"…"}'.encode(), sha, at)


async def test_detection_never_moves_later_and_survives_an_id_change(
    pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    repo = PostgresComplianceRepository(pool)
    tenant = TenantId(orgs[0])
    evaluation = FindingEvaluation(
        advisory_id="GHSA-aaaa-bbbb-cccc", component_purl=PURL, pain=3, evaluated_at=NOW
    )
    first = await repo.observe_findings(
        tenant, "w1", [_observation("GHSA-aaaa-bbbb-cccc", evaluation=evaluation)], now=NOW
    )
    ghsa_id = finding_id(PURL, "GHSA-aaaa-bbbb-cccc")
    assert first[ghsa_id].first_detected_at == NOW
    assert first[ghsa_id].evaluation == evaluation

    again = await repo.observe_findings(
        tenant, "w1", [_observation("GHSA-aaaa-bbbb-cccc")], now=NOW + timedelta(days=3)
    )
    assert again[ghsa_id].first_detected_at == NOW
    assert again[ghsa_id].evaluation == evaluation  # kept when not resubmitted

    renamed = await repo.observe_findings(
        tenant,
        "w1",
        [_observation("CVE-2026-0001", aliases=("GHSA-aaaa-bbbb-cccc",))],
        now=NOW + timedelta(days=5),
    )
    cve_row = renamed[finding_id(PURL, "CVE-2026-0001")]
    assert cve_row.first_detected_at == NOW
    assert cve_row.evaluation == evaluation


async def test_compliance_rows_are_tenant_isolated(pool: AppPool, orgs: tuple[UUID, UUID]) -> None:
    repo = PostgresComplianceRepository(pool)
    alpha, beta = TenantId(orgs[0]), TenantId(orgs[1])
    await repo.observe_findings(alpha, "w1", [_observation("CVE-2026-0001")], now=NOW)
    await repo.save_dossier(
        alpha, _dossier("w1", NOW), source=SOURCE, findings_total=1, clocks_overdue=0
    )
    assert await repo.list_watchlists(beta) == []
    assert await repo.latest_dossier(beta, "w1") is None
    later = await repo.observe_findings(
        beta, "w1", [_observation("CVE-2026-0001")], now=NOW + timedelta(days=1)
    )
    assert next(iter(later.values())).first_detected_at == NOW + timedelta(days=1)
    for table in TABLES:
        async with tenant_transaction(pool, beta) as conn:
            cur = await conn.execute(
                f"SELECT count(*) AS n FROM {table} WHERE organization_id = %s",  # noqa: S608
                (alpha.value,),
            )
            row = await cur.fetchone()
        assert row is not None and row["n"] == 0, table


async def test_latest_dossier_wins_and_every_hash_is_logged(
    pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    repo = PostgresComplianceRepository(pool)
    tenant = TenantId(orgs[0])
    newer, older = _dossier("w1", NOW, "b" * 64), _dossier("w1", NOW - timedelta(days=1))
    await repo.save_dossier(tenant, newer, source=SOURCE, findings_total=3, clocks_overdue=1)
    await repo.save_dossier(tenant, older, source=SOURCE, findings_total=2, clocks_overdue=0)
    latest = await repo.latest_dossier(tenant, "w1")
    assert latest == newer  # exact bytes, including non-ASCII, round-trip through TEXT
    (summary,) = await repo.list_watchlists(tenant)
    assert (summary.dossier_sha256, summary.clocks_overdue) == ("b" * 64, 1)
    async with tenant_transaction(pool, tenant) as conn:
        cur = await conn.execute("SELECT dossier_sha256 FROM compliance_dossier_log ORDER BY id")
        assert [r["dossier_sha256"] for r in await cur.fetchall()] == ["b" * 64, SHA]


async def test_watchlist_source_and_logged_hash_round_trip(
    pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    repo = PostgresComplianceRepository(pool)
    tenant, other = TenantId(orgs[0]), TenantId(orgs[1])
    stored = _dossier("w1", NOW)
    await repo.save_dossier(tenant, stored, source=SOURCE, findings_total=1, clocks_overdue=0)

    found = await repo.watchlist_source(tenant, "w1")
    assert found is not None
    source, revision = found
    assert source.framework is Framework.EU_CRA_ART14 and revision >= 1

    at = await repo.logged_hash(tenant, "w1", SHA)
    assert at is not None  # the hash is in the append-only log
    assert await repo.logged_hash(tenant, "w1", "0" * 64) is None  # unknown hash
    assert await repo.watchlist_source(tenant, "missing") is None  # unknown watchlist
    # Both are tenant-scoped: another organization sees neither.
    assert await repo.watchlist_source(other, "w1") is None
    assert await repo.logged_hash(other, "w1", SHA) is None


async def test_full_compile_against_postgres(pool: AppPool, orgs: tuple[UUID, UUID]) -> None:
    repo = PostgresComplianceRepository(pool)
    compiler = ComplianceCompiler(InMemoryAdvisoryFeed(OSV, KEV_LISTED), repo, clock=lambda: NOW)
    tenant = TenantId(orgs[0])
    compiled = await compiler.compile(
        tenant, DossierRequest("gateway", Framework.EU_CRA_ART14, None, SBOM)
    )
    found = await load_verified_dossier(repo, tenant, "gateway")
    assert found is not None
    dossier, stored = found
    assert stored.dossier_json == compiled.dossier_json
    assert dossier == compiled.dossier
    assert dossier.summary.findings_total == 1


def test_trigger_blocks_moving_detection_later_even_for_the_owner(
    database: PgDatabase, orgs: tuple[UUID, UUID]
) -> None:
    fid = finding_id(PURL, "CVE-2026-0001")
    with psycopg.connect(database.admin_url, autocommit=True) as conn:
        conn.execute(
            "INSERT INTO compliance_findings (organization_id, watchlist_id, finding_id,"
            " component_purl, advisory_id, first_detected_at, last_seen_at)"
            " VALUES (%s, 'w1', %s, %s, 'CVE-2026-0001', %s, %s)",
            (orgs[0], fid, PURL, NOW, NOW),
        )
        with pytest.raises(psycopg.errors.RaiseException, match="only move earlier"):
            conn.execute(
                "UPDATE compliance_findings SET first_detected_at = first_detected_at"
                " + interval '1 day' WHERE finding_id = %s",
                (fid,),
            )
        conn.execute(
            "UPDATE compliance_findings SET first_detected_at = first_detected_at"
            " - interval '1 day' WHERE finding_id = %s",
            (fid,),
        )


async def test_dossier_log_is_append_only(
    database: PgDatabase, pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    repo = PostgresComplianceRepository(pool)
    tenant = TenantId(orgs[0])
    await repo.save_dossier(
        tenant, _dossier("w1", NOW), source=SOURCE, findings_total=0, clocks_overdue=0
    )
    statements = (
        "UPDATE compliance_dossier_log SET dossier_sha256 = repeat('c', 64)",
        "DELETE FROM compliance_dossier_log",
        "TRUNCATE compliance_dossier_log",
    )
    for statement in statements:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            async with tenant_transaction(pool, tenant) as conn:
                await conn.execute(statement)
    with psycopg.connect(database.admin_url, autocommit=True) as conn:
        for statement in statements:
            with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
                conn.execute(statement)


async def test_check_constraints_reject_malformed_ids(
    pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    repo = PostgresComplianceRepository(pool)
    with pytest.raises(psycopg.errors.CheckViolation):
        await repo.save_dossier(
            TenantId(orgs[0]),
            _dossier("Bad ID!", NOW),
            source=SOURCE,
            findings_total=0,
            clocks_overdue=0,
        )


def test_new_tables_force_rls_and_hide_from_postgrest(database: PgDatabase) -> None:
    with psycopg.connect(database.admin_url) as conn:
        rows = conn.execute(
            "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class"
            " WHERE relname = ANY(%s)",
            (list(TABLES),),
        ).fetchall()
        assert len(rows) == 3
        assert all(enabled and forced for _, enabled, forced in rows)
        for role in ("anon", "authenticated"):
            for table in TABLES:
                row = conn.execute(
                    "SELECT has_table_privilege(%s, %s, 'SELECT,INSERT,UPDATE,DELETE')",
                    (role, table),
                ).fetchone()
                assert row is not None and row[0] is False, f"{role} can reach {table}"
        for privilege in ("DELETE", "TRUNCATE"):
            for table in TABLES:
                row = conn.execute(
                    "SELECT has_table_privilege('aegis_app', %s, %s)", (table, privilege)
                ).fetchone()
                assert row is not None and row[0] is False, f"aegis_app can {privilege} {table}"


async def test_refresh_replays_the_stored_source_against_fresh_feeds(
    pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    repo = PostgresComplianceRepository(pool)
    alpha, beta = TenantId(orgs[0]), TenantId(orgs[1])
    upload = ComplianceCompiler(InMemoryAdvisoryFeed(OSV, KEV_EMPTY), repo, clock=lambda: NOW)
    first = await upload.compile(
        alpha, DossierRequest("gateway", Framework.EU_CRA_ART14, None, SBOM)
    )
    assert first.dossier.findings[0].clocks == ()  # not exploited yet: no CRA obligation

    later = NOW + timedelta(hours=7)
    (candidate,) = await repo.refresh_candidates(alpha, generated_before=later, limit=10)
    assert (candidate.watchlist_id, candidate.revision) == ("gateway", 1)
    assert candidate.source.sbom.document_sha256 == first.dossier.sbom.document_sha256
    assert [c.purl for c in candidate.source.sbom.components] == [PURL]
    assert await repo.refresh_candidates(beta, generated_before=later, limit=10) == []
    assert set(orgs) <= {t.value for t in await repo.list_tenant_ids()}

    recheck = ComplianceCompiler(InMemoryAdvisoryFeed(OSV, KEV_LISTED), repo, clock=lambda: later)
    refreshed = await recheck.refresh(alpha, candidate)
    assert refreshed is not None
    clocks = {c.tier_id: c for c in refreshed.dossier.findings[0].clocks}
    assert set(clocks) == {"cra_early_warning", "cra_notification", "cra_final_report"}
    assert clocks["cra_early_warning"].revised_at == later  # new since the upload
    found = await load_verified_dossier(repo, alpha, "gateway")
    assert found is not None and found[1].dossier_sha256 == refreshed.dossier_sha256

    async with tenant_transaction(pool, alpha) as conn:
        cur = await conn.execute(
            "SELECT origin, sbom_sha256 FROM compliance_dossier_log ORDER BY id"
        )
        rows = [(r["origin"], r["sbom_sha256"]) for r in await cur.fetchall()]
    sbom_sha = first.dossier.sbom.document_sha256
    assert rows == [("upload", sbom_sha), ("refresh", sbom_sha)]


async def test_refresh_never_lands_over_a_newer_upload(
    pool: AppPool, orgs: tuple[UUID, UUID]
) -> None:
    repo = PostgresComplianceRepository(pool)
    tenant = TenantId(orgs[0])
    await repo.save_dossier(
        tenant, _dossier("w1", NOW), source=SOURCE, findings_total=0, clocks_overdue=0
    )
    (stale,) = await repo.refresh_candidates(
        tenant, generated_before=NOW + timedelta(hours=1), limit=5
    )
    newer = _dossier("w1", NOW + timedelta(minutes=5), "b" * 64)
    await repo.save_dossier(tenant, newer, source=SOURCE, findings_total=0, clocks_overdue=0)

    late = _dossier("w1", NOW + timedelta(minutes=10), "c" * 64)
    assert not await repo.save_refreshed_dossier(
        tenant, late, revision=stale.revision, findings_total=0, clocks_overdue=0
    )
    assert await repo.latest_dossier(tenant, "w1") == newer
    behind = _dossier("w1", NOW + timedelta(minutes=1), "d" * 64)  # current revision, older
    assert not await repo.save_refreshed_dossier(
        tenant, behind, revision=stale.revision + 1, findings_total=0, clocks_overdue=0
    )

    async with tenant_transaction(pool, tenant) as conn:
        await conn.execute("UPDATE compliance_watchlists SET sbom_document = NULL")
    # A watchlist with no stored source (written before migration 006) is never re-checked.
    assert (
        await repo.refresh_candidates(tenant, generated_before=NOW + timedelta(days=1), limit=5)
        == []
    )
