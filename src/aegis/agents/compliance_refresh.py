"""Unattended re-checks of stored watchlists against fresh OSV and KEV data (ADR-015).

A watchlist is due once its latest dossier is older than `max_age`. Each pass re-checks at
most `batch` watchlists, at most `per_tenant` from any one tenant, starting from a different
tenant each pass so no tenant can starve another. A feed outage ends the pass at once: every
other watchlist would fail the same way, and the fail-closed compile has written nothing.

Re-checks use only what the tenant already submitted (the stored SBOM, evidence and ledger)
and the same two public feeds as an upload. Nothing new is read, scanned or probed.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import structlog

from aegis.agents.compliance_compiler import ComplianceCompiler
from aegis.domain.errors import AdvisoryFeedUnavailableError, ComplianceInputError
from aegis.ports.interfaces import ComplianceRepository

log = structlog.get_logger(__name__)


@dataclass(frozen=True, slots=True)
class RefreshReport:
    checked: int = 0
    refreshed: int = 0
    superseded: int = 0  # an upload landed while the re-check ran; the upload wins
    failed: int = 0  # stored inputs this code no longer accepts; waits for an upload
    feed_unavailable: bool = False


def _utc_now() -> datetime:
    return datetime.now(UTC)


class ComplianceRefresher:
    def __init__(
        self,
        compiler: ComplianceCompiler,
        repository: ComplianceRepository,
        *,
        max_age: timedelta,
        batch: int,
        per_tenant: int = 3,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        if max_age <= timedelta(0) or batch < 1 or per_tenant < 1:
            raise ValueError("max_age, batch and per_tenant must be positive")
        self._compiler = compiler
        self._repository = repository
        self._max_age = max_age
        self._batch = batch
        self._per_tenant = per_tenant
        self._clock = clock
        self._turn = 0

    async def run_once(self) -> RefreshReport:
        tenants = list(await self._repository.list_tenant_ids())
        if not tenants:
            return RefreshReport()
        start = self._turn % len(tenants)
        self._turn += 1
        cutoff = self._clock() - self._max_age
        budget = self._batch
        checked = refreshed = superseded = failed = 0
        for tenant in tenants[start:] + tenants[:start]:
            if budget <= 0:
                break
            due = await self._repository.refresh_candidates(
                tenant, generated_before=cutoff, limit=min(self._per_tenant, budget)
            )
            for candidate in due:
                budget -= 1
                checked += 1
                try:
                    result = await self._compiler.refresh(tenant, candidate)
                except AdvisoryFeedUnavailableError:
                    log.warning("compliance_refresh_feed_unavailable", checked=checked)
                    return RefreshReport(
                        checked, refreshed, superseded, failed, feed_unavailable=True
                    )
                except ComplianceInputError as exc:
                    failed += 1
                    log.warning(
                        "compliance_refresh_rejected_source",
                        watchlist_id=candidate.watchlist_id,
                        reason=str(exc),
                    )
                    continue
                if result is None:
                    superseded += 1
                    continue
                refreshed += 1
                log.info(
                    "compliance_watchlist_refreshed",
                    watchlist_id=candidate.watchlist_id,
                    dossier_sha256=result.dossier_sha256,
                    findings=result.dossier.summary.findings_total,
                )
        return RefreshReport(checked, refreshed, superseded, failed)
