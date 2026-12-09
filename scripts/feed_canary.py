"""Daily schema-drift canary for the two public advisory feeds (ADR-013).

    uv run python scripts/feed_canary.py

Runs the production feed adapter and parsers against the live OSV.dev and CISA KEV feeds and
checks facts that cannot change: Log4Shell in log4j-core 2.14.1 is CVE-2021-44228, CRITICAL,
KEV-listed with due date 2021-12-24 and fixed in 2.15.0. If OSV or CISA rename a field, the
parsers fail closed and this exits non-zero, which the scheduled workflow turns into an issue
before any customer compile hits the same error. Read-only: one batched query, a few record
fetches and one catalog download. No customer data is sent.
"""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import date

import httpx

from aegis.adapters.advisory_feeds import OsvKevAdvisoryFeed
from aegis.domain.compliance.cvss import Severity
from aegis.domain.errors import AdvisoryFeedUnavailableError

LOG4J_PURL = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
UNKNOWN_PURL = "pkg:pypi/aegis-feed-canary-does-not-exist@0.0.0"
MIN_KEV_ENTRIES = 1_000


async def run() -> list[str]:
    failures: list[str] = []
    async with httpx.AsyncClient() as http:
        feed = OsvKevAdvisoryFeed(http)
        catalog, stale = await feed.kev_snapshot()
        if stale or len(catalog.entries) < MIN_KEV_ENTRIES:
            failures.append(f"KEV catalog has {len(catalog.entries)} entries (stale={stale})")
        lookup = await feed.lookup([LOG4J_PURL, UNKNOWN_PURL])

    found = {(m.component_purl, m.advisory.advisory_id): m.advisory for m in lookup.matches}
    if any(purl == UNKNOWN_PURL for purl, _ in found):
        failures.append("a non-existent package matched advisories")
    log4shell = found.get((LOG4J_PURL, "CVE-2021-44228"))
    if log4shell is None:
        failures.append("CVE-2021-44228 not found for log4j-core 2.14.1")
    else:
        if log4shell.severity is not Severity.CRITICAL:
            failures.append(f"CVE-2021-44228 severity is {log4shell.severity}")
        if log4shell.kev is None or log4shell.kev.due_date != date(2021, 12, 24):
            failures.append("CVE-2021-44228 is not KEV-listed with due date 2021-12-24")
        if "2.15.0" not in log4shell.fixed_versions:
            failures.append(f"fixed versions changed: {log4shell.fixed_versions}")
    print(
        json.dumps(
            {
                "kev_catalog_version": lookup.sources.kev_catalog_version,
                "kev_entries": len(catalog.entries),
                "osv_records": lookup.sources.osv_records,
                "advisories": sorted(advisory_id for _, advisory_id in found),
                "failures": failures,
            },
            indent=2,
        )
    )
    return failures


def main() -> None:
    try:
        failures = asyncio.run(run())
    except AdvisoryFeedUnavailableError as exc:
        print(f"feed canary: {exc}", file=sys.stderr)
        sys.exit(2)
    if failures:
        sys.exit(1)


if __name__ == "__main__":
    main()
