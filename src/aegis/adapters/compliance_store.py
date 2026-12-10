"""Compliance ledger repositories: in-memory (tests, demos) and PostgreSQL (ADR-014).

Both apply the same domain merge (`plan_upserts`). Postgres additionally enforces the two
invariants in the schema (migration 005): a trigger rejects any UPDATE that moves
`first_detected_at` later, and the dossier hash log rejects UPDATE, DELETE and TRUNCATE. Every
statement runs in `tenant_transaction`, so FORCE ROW LEVEL SECURITY scopes it to one tenant.
The one exception, `list_tenant_ids`, reads the tenant registry (see postgres_store).

Uploads store the watchlist's source and bump its revision. Re-checks (ADR-015) save only
against the revision they read, and are logged with origin `refresh`.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import datetime
from typing import Final
from uuid import UUID

import structlog
from psycopg.rows import DictRow
from pydantic import ValidationError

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
from aegis.domain.compliance.watchlist import RefreshCandidate, WatchlistSource
from aegis.domain.models import TenantId

log = structlog.get_logger(__name__)

MAX_WATCHLISTS_LISTED: Final = 100


class InMemoryComplianceRepository:
    def __init__(self) -> None:
        self._findings: dict[tuple[UUID, str, str], StoredFinding] = {}
        self._dossiers: dict[tuple[UUID, str], tuple[StoredDossier, WatchlistSummary]] = {}
        self._sources: dict[tuple[UUID, str], tuple[WatchlistSource, int]] = {}
        # (tenant, watchlist, dossier sha256, origin)
        self.log: list[tuple[UUID, str, str, str]] = []
        self._log_times: dict[tuple[UUID, str, str], datetime] = {}
        self._lock = asyncio.Lock()

    async def list_tenant_ids(self) -> Sequence[TenantId]:
        return [TenantId(org) for org in sorted({org for org, _ in self._dossiers})]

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
        source: WatchlistSource,
        findings_total: int,
        clocks_overdue: int,
    ) -> None:
        async with self._lock:
            key = (tenant.value, dossier.watchlist_id)
            current = self._dossiers.get(key)
            if current is None or current[0].generated_at <= dossier.generated_at:
                self._store(key, dossier, findings_total, clocks_overdue)
                revision = self._sources[key][1] if key in self._sources else 0
                self._sources[key] = (source, revision + 1)
            self._append_log(tenant, dossier, "upload")

    async def save_refreshed_dossier(
        self,
        tenant: TenantId,
        dossier: StoredDossier,
        *,
        revision: int,
        findings_total: int,
        clocks_overdue: int,
    ) -> bool:
        async with self._lock:
            key = (tenant.value, dossier.watchlist_id)
            current = self._dossiers.get(key)
            stored = self._sources.get(key)
            if current is None or stored is None or stored[1] != revision:
                return False
            if current[0].generated_at > dossier.generated_at:
                return False
            self._store(key, dossier, findings_total, clocks_overdue)
            self._append_log(tenant, dossier, "refresh")
            return True

    def _append_log(self, tenant: TenantId, dossier: StoredDossier, origin: str) -> None:
        self.log.append((tenant.value, dossier.watchlist_id, dossier.dossier_sha256, origin))
        self._log_times.setdefault(
            (tenant.value, dossier.watchlist_id, dossier.dossier_sha256), dossier.generated_at
        )

    def _store(
        self,
        key: tuple[UUID, str],
        dossier: StoredDossier,
        findings_total: int,
        clocks_overdue: int,
    ) -> None:
        summary = WatchlistSummary(
            watchlist_id=dossier.watchlist_id,
            framework=dossier.framework,
            dossier_sha256=dossier.dossier_sha256,
            generated_at=dossier.generated_at,
            findings_total=findings_total,
            clocks_overdue=clocks_overdue,
        )
        self._dossiers[key] = (dossier, summary)

    async def refresh_candidates(
        self, tenant: TenantId, *, generated_before: datetime, limit: int
    ) -> Sequence[RefreshCandidate]:
        due = [
            RefreshCandidate(
                watchlist_id, source, revision, self._dossiers[(org, watchlist_id)][0].generated_at
            )
            for (org, watchlist_id), (source, revision) in self._sources.items()
            if org == tenant.value
            and self._dossiers[(org, watchlist_id)][0].generated_at < generated_before
        ]
        due.sort(key=lambda c: (c.generated_at, c.watchlist_id))
        return due[:limit]

    async def watchlist_source(
        self, tenant: TenantId, watchlist_id: str
    ) -> tuple[WatchlistSource, int] | None:
        return self._sources.get((tenant.value, watchlist_id))

    async def latest_dossier(self, tenant: TenantId, watchlist_id: str) -> StoredDossier | None:
        found = self._dossiers.get((tenant.value, watchlist_id))
        return found[0] if found is not None else None

    async def list_watchlists(self, tenant: TenantId) -> Sequence[WatchlistSummary]:
        rows = [summary for (org, _), (_, summary) in self._dossiers.items() if org == tenant.value]
        rows.sort(key=lambda s: (s.generated_at, s.watchlist_id), reverse=True)
        return rows[:MAX_WATCHLISTS_LISTED]

    async def logged_hash(
        self, tenant: TenantId, watchlist_id: str, dossier_sha256: str
    ) -> datetime | None:
        return self._log_times.get((tenant.value, watchlist_id, dossier_sha256))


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
     generated_at, findings_total, clocks_overdue, fedramp_class, sbom_document, evidence,
     inputs_revision)
VALUES (%(org)s, %(watchlist)s, %(framework)s, %(json)s, %(sha)s, %(sbom)s,
        %(generated)s, %(findings)s, %(overdue)s, %(fedramp_class)s, %(sbom_document)s::jsonb,
        %(evidence)s::jsonb, 1)
ON CONFLICT (organization_id, watchlist_id) DO UPDATE SET
    framework = EXCLUDED.framework,
    dossier_json = EXCLUDED.dossier_json,
    dossier_sha256 = EXCLUDED.dossier_sha256,
    sbom_sha256 = EXCLUDED.sbom_sha256,
    generated_at = EXCLUDED.generated_at,
    findings_total = EXCLUDED.findings_total,
    clocks_overdue = EXCLUDED.clocks_overdue,
    fedramp_class = EXCLUDED.fedramp_class,
    sbom_document = EXCLUDED.sbom_document,
    evidence = EXCLUDED.evidence,
    inputs_revision = cw.inputs_revision + 1
WHERE cw.generated_at <= EXCLUDED.generated_at
"""

# A re-check lands only on the revision it read, and never over a newer dossier.
_SAVE_REFRESHED: Final = """
UPDATE compliance_watchlists SET
    dossier_json = %(json)s,
    dossier_sha256 = %(sha)s,
    generated_at = %(generated)s,
    findings_total = %(findings)s,
    clocks_overdue = %(overdue)s
WHERE watchlist_id = %(watchlist)s
  AND inputs_revision = %(revision)s
  AND generated_at <= %(generated)s
RETURNING sbom_sha256
"""

_APPEND_LOG: Final = """
INSERT INTO compliance_dossier_log
    (organization_id, watchlist_id, framework, dossier_sha256, sbom_sha256, generated_at,
     findings_total, clocks_overdue, origin)
VALUES (%(org)s, %(watchlist)s, %(framework)s, %(sha)s, %(sbom)s, %(generated)s,
        %(findings)s, %(overdue)s, %(origin)s)
"""

_REFRESH_CANDIDATES: Final = """
SELECT watchlist_id, framework, fedramp_class, sbom_document, evidence, inputs_revision,
       generated_at
FROM compliance_watchlists
WHERE sbom_document IS NOT NULL AND generated_at < %s
ORDER BY generated_at, watchlist_id
LIMIT %s
"""


def _dossier_params(
    tenant: TenantId, dossier: StoredDossier, findings_total: int, clocks_overdue: int
) -> dict[str, object]:
    return {
        "org": tenant.value,
        "watchlist": dossier.watchlist_id,
        "framework": dossier.framework,
        "json": dossier.dossier_json.decode("utf-8"),
        "sha": dossier.dossier_sha256,
        "generated": dossier.generated_at,
        "findings": findings_total,
        "overdue": clocks_overdue,
    }


def _parse_source(row: DictRow) -> WatchlistSource | None:
    """Rebuild a stored source, or None (with a log line) if this code no longer reads it."""
    try:
        return WatchlistSource.parse(
            framework=row["framework"],
            fedramp_class=row["fedramp_class"],
            sbom_document=row["sbom_document"],
            evidence_document=row["evidence"],
        )
    except (ValidationError, ValueError):
        log.warning("compliance_source_unreadable", watchlist_id=row["watchlist_id"])
        return None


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

    async def list_tenant_ids(self) -> Sequence[TenantId]:
        # Documented exception: `organizations` is the tenant registry (no tenant column, no RLS).
        async with self._pool.connection() as conn:
            cur = await conn.execute("SELECT id FROM organizations ORDER BY id")
            return [TenantId(row["id"]) for row in await cur.fetchall()]

    async def save_dossier(
        self,
        tenant: TenantId,
        dossier: StoredDossier,
        *,
        source: WatchlistSource,
        findings_total: int,
        clocks_overdue: int,
    ) -> None:
        params = {
            **_dossier_params(tenant, dossier, findings_total, clocks_overdue),
            "sbom": source.sbom.document_sha256,
            "fedramp_class": source.fedramp_class.value if source.fedramp_class else None,
            "sbom_document": json.dumps(source.sbom_document(), separators=(",", ":")),
            "evidence": json.dumps(source.evidence_document(), separators=(",", ":")),
            "origin": "upload",
        }
        async with tenant_transaction(self._pool, tenant) as conn:
            await conn.execute(_UPSERT_WATCHLIST, params)
            await conn.execute(_APPEND_LOG, params)

    async def save_refreshed_dossier(
        self,
        tenant: TenantId,
        dossier: StoredDossier,
        *,
        revision: int,
        findings_total: int,
        clocks_overdue: int,
    ) -> bool:
        params = {
            **_dossier_params(tenant, dossier, findings_total, clocks_overdue),
            "revision": revision,
            "origin": "refresh",
        }
        async with tenant_transaction(self._pool, tenant) as conn:
            cur = await conn.execute(_SAVE_REFRESHED, params)
            row = await cur.fetchone()
            if row is None:
                return False
            await conn.execute(_APPEND_LOG, {**params, "sbom": row["sbom_sha256"]})
            return True

    async def refresh_candidates(
        self, tenant: TenantId, *, generated_before: datetime, limit: int
    ) -> Sequence[RefreshCandidate]:
        async with tenant_transaction(self._pool, tenant) as conn:
            cur = await conn.execute(_REFRESH_CANDIDATES, (generated_before, limit))
            rows = await cur.fetchall()
        candidates: list[RefreshCandidate] = []
        for row in rows:
            source = _parse_source(row)
            if source is None:
                continue
            candidates.append(
                RefreshCandidate(
                    watchlist_id=row["watchlist_id"],
                    source=source,
                    revision=row["inputs_revision"],
                    generated_at=row["generated_at"],
                )
            )
        return candidates

    async def watchlist_source(
        self, tenant: TenantId, watchlist_id: str
    ) -> tuple[WatchlistSource, int] | None:
        async with tenant_transaction(self._pool, tenant) as conn:
            cur = await conn.execute(
                "SELECT watchlist_id, framework, fedramp_class, sbom_document, evidence,"
                " inputs_revision FROM compliance_watchlists"
                " WHERE watchlist_id = %s AND sbom_document IS NOT NULL",
                (watchlist_id,),
            )
            row = await cur.fetchone()
        if row is None:
            return None
        source = _parse_source(row)
        return (source, row["inputs_revision"]) if source is not None else None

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

    async def logged_hash(
        self, tenant: TenantId, watchlist_id: str, dossier_sha256: str
    ) -> datetime | None:
        async with tenant_transaction(self._pool, tenant) as conn:
            cur = await conn.execute(
                "SELECT min(logged_at) AS at FROM compliance_dossier_log"
                " WHERE watchlist_id = %s AND dossier_sha256 = %s",
                (watchlist_id, dossier_sha256),
            )
            row = await cur.fetchone()
        return row["at"] if row is not None else None
