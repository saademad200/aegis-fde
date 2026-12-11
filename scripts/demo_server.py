"""Launch the Aegis API on the in-memory backend for a fully offline, reproducible demo.

    uv run python scripts/demo_server.py          # serves http://127.0.0.1:8000

Non-production by construction: storage is memory-only, the LLM and embedder are the
deterministic fakes (no network, no API keys), the outbox worker is off, and the advisory
feed is a small SYNTHETIC OSV/KEV set defined below (only CVE-2021-44228 / Log4Shell is real
public data; every other package and id is invented). Dossier signing and the read-only
compliance console are enabled with FIXED, PUBLIC demo secrets so the signed evidence and the
UI are reproducible across restarts.

The secrets below are non-secret demo values, safe to commit; the production config gate
(`config.py`, `env == "production"`) refuses them, so this launcher can never be a prod server.

Console:  http://127.0.0.1:8000/console/<organization_id>/compliance   (Basic auth; password: demo)
API docs: http://127.0.0.1:8000/docs
Drive a full signed-dossier compile with:  scripts/run_demo.sh
"""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from typing import Any

import uvicorn
from fastapi import FastAPI
from pydantic import SecretStr

from aegis.adapters.advisory_feeds import InMemoryAdvisoryFeed
from aegis.bootstrap import build_container
from aegis.config import Settings
from aegis.protocols.rest_api import create_app

# Public, non-secret demo values. Safe to commit; rejected by the production config gate.
DEMO_MASTER_KEY = "aegis-demo-master-key"  # noqa: S105 - public demo value, not a credential
DEMO_SIGNING_SEED = "Jlq5f2V8OZ78gfN-suPLPf3kno2QlgWOCMYrN4Or0Js"  # noqa: S105 - demo Ed25519 seed
DEMO_CONSOLE_PASSWORD = "demo"  # noqa: S105 - public demo console password
DEMO_HOST = "127.0.0.1"
DEMO_PORT = 8000

# SBOM component purls the synthetic feed answers for (see scripts/demo_sbom.cdx.json).
LOG4J_PURL = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
EXAMPLE_PURL = "pkg:pypi/examplelib@1.0.0"


def demo_osv_by_purl() -> dict[str, list[dict[str, Any]]]:
    """OSV documents shaped exactly like api.osv.dev, parsed through the real feed parsers."""
    return {
        LOG4J_PURL: [
            {
                "id": "GHSA-jfh8-c2jp-5v3q",
                "modified": "2025-02-04T18:54:03Z",
                "published": "2021-12-10T00:40:56Z",
                "aliases": ["CVE-2021-44228"],
                "summary": "Remote code injection in Log4j",
                "severity": [
                    {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}
                ],
                "affected": [
                    {
                        "package": {
                            "ecosystem": "Maven",
                            "name": "org.apache.logging.log4j:log4j-core",
                            "purl": "pkg:maven/org.apache.logging.log4j/log4j-core",
                        },
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.12.2"}],
                            },
                            {
                                "type": "ECOSYSTEM",
                                "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}],
                            },
                        ],
                    }
                ],
                "database_specific": {"severity": "CRITICAL"},
            }
        ],
        EXAMPLE_PURL: [
            {
                "id": "GHSA-aaaa-bbbb-cccc",
                "modified": "2026-12-02T00:00:00Z",
                "published": "2026-11-30T10:00:00Z",
                "aliases": ["CVE-2026-0001"],
                "summary": "Unsafe deserialization in examplelib (synthetic demo entry)",
                "severity": [
                    {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}
                ],
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "examplelib"},
                        "ranges": [
                            {
                                "type": "ECOSYSTEM",
                                "events": [{"introduced": "0"}, {"fixed": "1.0.1"}],
                            }
                        ],
                    }
                ],
                "database_specific": {"severity": "HIGH"},
            }
        ],
    }


def demo_kev_catalog(today: date) -> dict[str, Any]:
    """CISA KEV catalog shaped like the real feed; dates are relative so clock states persist."""
    return {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": f"{today:%Y.%m.%d}",
        "dateReleased": f"{today:%Y-%m-%d}T17:00:00.0000Z",
        "count": 2,
        "vulnerabilities": [
            {
                "cveID": "CVE-2021-44228",
                "vendorProject": "Apache",
                "product": "Log4j2",
                "vulnerabilityName": "Apache Log4j2 Remote Code Execution Vulnerability",
                "dateAdded": "2021-12-10",
                "shortDescription": "JNDI does not protect against attacker-controlled LDAP.",
                "requiredAction": "Apply updates per vendor instructions.",
                "dueDate": "2021-12-24",
                "knownRansomwareCampaignUse": "Known",
                "notes": "",
                "cwes": ["CWE-20", "CWE-400", "CWE-502"],
            },
            {
                "cveID": "CVE-2026-0001",
                "vendorProject": "Example",
                "product": "examplelib",
                "vulnerabilityName": "examplelib deserialization (synthetic demo entry)",
                "dateAdded": f"{today - timedelta(days=1):%Y-%m-%d}",
                "shortDescription": "Synthetic entry for the offline demo.",
                "requiredAction": "Apply updates per vendor instructions.",
                "dueDate": f"{today + timedelta(days=13):%Y-%m-%d}",
                "knownRansomwareCampaignUse": "Unknown",
                "notes": "",
                "cwes": [],
            },
        ],
    }


def build_demo_app() -> FastAPI:
    settings = Settings(  # type: ignore[call-arg]  # _env_file isolates the demo from the dev .env
        _env_file=None,  # hermetic: ignore the developer's local .env entirely
        storage_backend="memory",
        llm_provider="fake",
        embedding_provider="fake",
        worker_enabled=False,
        webhook_master_key=SecretStr(DEMO_MASTER_KEY),
        dossier_signing_key=SecretStr(DEMO_SIGNING_SEED),
        console_token=SecretStr(DEMO_CONSOLE_PASSWORD),
    )
    feed = InMemoryAdvisoryFeed(demo_osv_by_purl(), demo_kev_catalog(datetime.now(UTC).date()))
    return create_app(build_container(settings, advisories=feed))


app = build_demo_app()


if __name__ == "__main__":
    uvicorn.run(app, host=DEMO_HOST, port=DEMO_PORT, log_level="warning")
