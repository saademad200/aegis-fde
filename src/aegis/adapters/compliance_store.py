"""Compliance ledger repositories: in-memory (tests, demos) and PostgreSQL (ADR-014).

Both apply the same domain merge (`plan_upserts`). Postgres additionally enforces the two
invariants in the schema (migration 005): a trigger rejects any UPDATE that moves
`first_detected_at` later, and the dossier hash log rejects UPDATE, DELETE and TRUNCATE. Every
statement runs in `tenant_transaction`, so FORCE ROW LEVEL SECURITY scopes it to one tenant.
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import datetime
from typing import Final
from uuid import UUID

from psycopg.rows import DictRow

from aegis.adapters.postgres_store import AppPool, tenant_transaction
from aegis.domain.compliance.clock import FindingEvaluation
from aegis.domain.compliance.ledger import (
    FindingObservation,
    StoredDossier,
    StoredFinding,
    WatchlistSummary,
    plan_upserts,
    related_ids,
)
from aegis.domain.models import TenantId

MAX_WATCHLISTS_LISTED: Final = 100


class InMemoryComplianceRepository:
    def __init__(self) -> None:
        self._findings: dict[tuple[UUID, str, str], StoredFinding] = {}
        self._dossiers: dict[tuple[UUID, str], tuple[StoredDossier, WatchlistSummary]] = {}
        self.log: list[tuple[UUID, str, str]] = []  # (tenant, watchlist, dossier sha256)
        self._lock = asyncio.Lock()

    async def observe_findings(
        self,
        tenant: TenantId,
        watchlist_id: str,
        observations: Sequence[FindingObservation],
        *,
        now: datetime,
    ) -> Mapping[str, StoredFinding]:
        async with self._lock:
            existing = {
                fid: self._findings[(tenant.value, watchlist_id, fid)]
                for fid in related_ids(observations)
                if (tenant.value, watchlist_id, fid) in self._findings
            }
            stored: dict[str, StoredFinding] = {}
            for row in plan_upserts(observations, existing, now):
                key = (tenant.value, watchlist_id, row.finding_id)
                previous = self._findings.get(key)
                if previous is not None:
                    row = replace(
                        row,
                        first_detected_at=min(previous.first_detected_at, row.first_detected_at),
                        evaluation=row.evaluation or previous.evaluation,
                    )
                self._findings[key] = row
                stored[row.finding_id] = row
            return stored

    async def save_dossier(
        self,
        tenant: TenantId,
        dossier: StoredDossier,
        *,
        sbom_sha256: str,
        findings_total: int,
        clocks_overdue: int,
    ) -> None:
        async with self._lock:
            key = (tenant.value, dossier.watchlist_id)
            current = self._dossiers.get(key)
            if current is None or current[0].generated_at <= dossier.generated_at:
                summary = WatchlistSummary(
                    watchlist_id=dossier.watchlist_id,
                    framework=dossier.framework,
                    dossier_sha256=dossier.dossier_sha256,
                    generated_at=dossier.generated_at,
                    findings_total=findings_total,
                    clocks_overdue=clocks_overdue,
                )
                self._dossiers[key] = (dossier, summary)
            self.log.append((tenant.value, dossier.watchlist_id, dossier.dossier_sha256))

    async def latest_dossier(self, tenant: TenantId, watchlist_id: str) -> StoredDossier | None:
        found = self._dossiers.get((tenant.value, watchlist_id))
        return found[0] if found is not None else None

    async def list_watchlists(self, tenant: TenantId) -> Sequence[WatchlistSummary]:
        rows = [summary for (org, _), (_, summary) in self._dossiers.items() if org == tenant.value]
        rows.sort(key=lambda s: (s.generated_at, s.watchlist_id), reverse=True)
        return rows[:MAX_WATCHLISTS_LISTED]


_UPSERT_FINDINGS: Final = """
INSERT INTO compliance_findings AS cf
    (organization_id, watchlist_id, finding_id, component_purl, advisory_id,
     first_detected_at, last_seen_at, evaluation)
SELECT %(org)s, %(watchlist)s, f.finding_id, f.component_purl, f.advisory_id,
       f.first_detected_at, %(now)s, f.evaluation::jsonb
FROM unnest(%(ids)s::text[], %(purls)s::text[], %(advisories)s::text[],
            %(detected)s::timestamptz[], %(evaluations)s::text[])
     AS f(finding_id, component_purl, advisory_id, first_detected_at, evaluation)
ON CONFLICT (organization_id, watchlist_id, finding_id) DO UPDATE SET
    first_detected_at = LEAST(cf.first_detected_at, EXCLUDED.first_detected_at),
    last_seen_at = EXCLUDED.last_seen_at,
    evaluation = COALESCE(EXCLUDED.evaluation, cf.evaluation)
RETURNING finding_id, component_purl, advisory_id, first_detected_at, evaluation
"""

_UPSERT_WATCHLIST: Final = """
INSERT INTO compliance_watchlists AS cw
    (organization_id, watchlist_id, framework, dossier_json, dossier_sha256, sbom_sha256,
     generated_at, findings_total, clocks_overdue)
VALUES (%(org)s, %(watchlist)s, %(framework)s, %(json)s, %(sha)s, %(sbom)s,
        %(generated)s, %(findings)s, %(overdue)s)
ON CONFLICT (organization_id, watchlist_id) DO UPDATE SET
    framework = EXCLUDED.framework,
    dossier_json = EXCLUDED.dossier_json,
    dossier_sha256 = EXCLUDED.dossier_sha256,
    sbom_sha256 = EXCLUDED.sbom_sha256,
    generated_at = EXCLUDED.generated_at,
    findings_total = EXCLUDED.findings_total,
    clocks_overdue = EXCLUDED.clocks_overdue
WHERE cw.generated_at <= EXCLUDED.generated_at
"""

_APPEND_LOG: Final = """
INSERT INTO compliance_dossier_log
    (organization_id, watchlist_id, framework, dossier_sha256, sbom_sha256, generated_at,
     findings_total, clocks_overdue)
VALUES (%(org)s, %(watchlist)s, %(framework)s, %(sha)s, %(sbom)s, %(generated)s,
        %(findings)s, %(overdue)s)
"""


def _stored_finding(row: DictRow) -> StoredFinding:
    evaluation = row["evaluation"]
    return StoredFinding(
        finding_id=row["finding_id"],
        component_purl=row["component_purl"],
        advisory_id=row["advisory_id"],
        first_detected_at=row["first_detected_at"],
        evaluation=FindingEvaluation.model_validate(evaluation) if evaluation else None,
    )


class PostgresComplianceRepository:
    def __init__(self, pool: AppPool) -> None:
        self._pool = pool

    async def observe_findings(
        self,
        tenant: TenantId,
        watchlist_id: str,
        observations: Sequence[FindingObservation],
        *,
        now: datetime,
    ) -> Mapping[str, StoredFinding]:
        if not observations:
            return {}
        async with tenant_transaction(self._pool, tenant) as conn:
            cur = await conn.execute(
                "SELECT finding_id, component_purl, advisory_id, first_detected_at, evaluation"
                " FROM compliance_findings WHERE watchlist_id = %s AND finding_id = ANY(%s)",
                (watchlist_id, related_ids(observations)),
            )
            existing = {row["finding_id"]: _stored_finding(row) for row in await cur.fetchall()}
            rows = plan_upserts(observations, existing, now)
            cur = await conn.execute(
                _UPSERT_FINDINGS,
                {
                    "org": tenant.value,
                    "watchlist": watchlist_id,
                    "now": now,
                    "ids": [r.finding_id for r in rows],
                    "purls": [r.component_purl for r in rows],
                    "advisories": [r.advisory_id for r in rows],
                    "detected": [r.first_detected_at for r in rows],
                    "evaluations": [
                        r.evaluation.model_dump_json() if r.evaluation is not None else None
                        for r in rows
                    ],
                },
            )
            return {row["finding_id"]: _stored_finding(row) for row in await cur.fetchall()}

    async def save_dossier(
        self,
        tenant: TenantId,
        dossier: StoredDossier,
        *,
        sbom_sha256: str,
        findings_total: int,
        clocks_overdue: int,
    ) -> None:
        params = {
            "org": tenant.value,
            "watchlist": dossier.watchlist_id,
            "framework": dossier.framework,
            "json": dossier.dossier_json.decode("utf-8"),
            "sha": dossier.dossier_sha256,
            "sbom": sbom_sha256,
            "generated": dossier.generated_at,
            "findings": findings_total,
            "overdue": clocks_overdue,
        }
        async with tenant_transaction(self._pool, tenant) as conn:
            await conn.execute(_UPSERT_WATCHLIST, params)
            await conn.execute(_APPEND_LOG, params)

    async def latest_dossier(self, tenant: TenantId, watchlist_id: str) -> StoredDossier | None:
        async with tenant_transaction(self._pool, tenant) as conn:
            cur = await conn.execute(
                "SELECT watchlist_id, framework, dossier_json, dossier_sha256, generated_at"
                " FROM compliance_watchlists WHERE watchlist_id = %s",
                (watchlist_id,),
            )
            row = await cur.fetchone()
        if row is None:
            return None
        return StoredDossier(
            watchlist_id=row["watchlist_id"],
            framework=row["framework"],
            dossier_json=row["dossier_json"].encode("utf-8"),
            dossier_sha256=row["dossier_sha256"],
            generated_at=row["generated_at"],
        )

    async def list_watchlists(self, tenant: TenantId) -> Sequence[WatchlistSummary]:
        async with tenant_transaction(self._pool, tenant) as conn:
            cur = await conn.execute(
                "SELECT watchlist_id, framework, dossier_sha256, generated_at, findings_total,"
                " clocks_overdue FROM compliance_watchlists"
                " ORDER BY generated_at DESC, watchlist_id DESC LIMIT %s",
                (MAX_WATCHLISTS_LISTED,),
            )
            rows = await cur.fetchall()
        return [
            WatchlistSummary(
                watchlist_id=row["watchlist_id"],
                framework=row["framework"],
                dossier_sha256=row["dossier_sha256"],
                generated_at=row["generated_at"],
                findings_total=row["findings_total"],
                clocks_overdue=row["clocks_overdue"],
            )
            for row in rows
        ]
