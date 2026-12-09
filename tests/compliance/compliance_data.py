"""Synthetic SBOMs plus OSV/KEV documents shaped exactly like the live feeds.

Only CVE-2021-44228 (Log4Shell) is real public data; every other package and id is invented.
KEV dates for the synthetic CVE are relative to `today`, so clock states do not rot.
"""

from __future__ import annotations

import json
from datetime import date, timedelta
from typing import Any, Final

LOG4J_PURL: Final = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"
EXAMPLE_PURL: Final = "pkg:pypi/examplelib@1.0.0"
CLEAN_PURL: Final = "pkg:pypi/clean-lib@3.1.0"
HOSTILE_SUMMARY: Final = "<script>alert(1)</script> | `x` [link](javascript:alert(1))"


def cyclonedx_sbom() -> str:
    return json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
            "version": 1,
            "metadata": {"component": {"type": "application", "name": "pump-gateway"}},
            "components": [
                {
                    "type": "library",
                    "bom-ref": "log4j",
                    "name": "log4j-core",
                    "version": "2.14.1",
                    "purl": LOG4J_PURL,
                },
                {
                    "type": "library",
                    "bom-ref": "examplelib",
                    "name": "examplelib",
                    "version": "1.0.0",
                    "purl": EXAMPLE_PURL,
                    "components": [
                        {
                            "type": "library",
                            "name": "clean-lib",
                            "version": "3.1.0",
                            "purl": "pkg:pypi/clean-lib@3.1.0?arch=x86_64",
                        }
                    ],
                },
                {"type": "library", "name": "vendored-blob", "version": "0.9"},
            ],
        },
        indent=2,
    )


def spdx_sbom() -> str:
    return json.dumps(
        {
            "spdxVersion": "SPDX-2.3",
            "dataLicense": "CC0-1.0",
            "SPDXID": "SPDXRef-DOCUMENT",
            "name": "pump-gateway",
            "packages": [
                {
                    "SPDXID": "SPDXRef-log4j",
                    "name": "log4j-core",
                    "versionInfo": "2.14.1",
                    "externalRefs": [
                        {
                            "referenceCategory": "PACKAGE-MANAGER",
                            "referenceType": "purl",
                            "referenceLocator": LOG4J_PURL,
                        }
                    ],
                },
                {"SPDXID": "SPDXRef-blob", "name": "vendored-blob", "versionInfo": "0.9"},
            ],
        }
    )


def kev_catalog(today: date) -> dict[str, Any]:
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
                "shortDescription": "JNDI does not protect against attacker LDAP.",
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
                "vulnerabilityName": "examplelib deserialization",
                "dateAdded": f"{today - timedelta(days=1):%Y-%m-%d}",
                "shortDescription": "Synthetic entry for tests.",
                "requiredAction": "Apply updates per vendor instructions.",
                "dueDate": f"{today + timedelta(days=13):%Y-%m-%d}",
                "knownRansomwareCampaignUse": "Unknown",
                "notes": "",
                "cwes": [],
            },
        ],
    }


LOG4J_GHSA: Final[dict[str, Any]] = {
    "id": "GHSA-jfh8-c2jp-5v3q",
    "modified": "2025-02-04T18:54:03Z",
    "published": "2021-12-10T00:40:56Z",
    "aliases": ["CVE-2021-44228"],
    "summary": "Remote code injection in Log4j",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}],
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
                    "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}],
                },
                {
                    "type": "ECOSYSTEM",
                    "events": [{"introduced": "2.0-beta9"}, {"fixed": "2.12.2"}],
                },
            ],
        }
    ],
    "database_specific": {"severity": "CRITICAL", "github_reviewed": True},
}

EXAMPLE_PYSEC: Final[dict[str, Any]] = {
    "id": "PYSEC-2026-1",
    "modified": "2026-12-01T00:00:00Z",
    "published": "2026-11-30T09:00:00Z",
    "aliases": ["CVE-2026-0001", "GHSA-aaaa-bbbb-cccc"],
    "summary": "examplelib deserialization (PyPA record)",
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "examplelib"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}],
        }
    ],
}

EXAMPLE_GHSA: Final[dict[str, Any]] = {
    "id": "GHSA-aaaa-bbbb-cccc",
    "modified": "2026-12-02T00:00:00Z",
    "published": "2026-11-30T10:00:00Z",
    "aliases": ["CVE-2026-0001"],
    "summary": "Unsafe deserialization in examplelib",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"}],
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "ExampleLib"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}],
        }
    ],
    "database_specific": {"severity": "HIGH"},
}

EXAMPLE_MODERATE: Final[dict[str, Any]] = {
    "id": "GHSA-mmmm-nnnn-pppp",
    "modified": "2026-12-03T00:00:00Z",
    "published": "2026-12-03T00:00:00Z",
    "aliases": [],
    "summary": HOSTILE_SUMMARY,
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "examplelib"},
            "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
        }
    ],
    "database_specific": {"severity": "MODERATE"},
}

OSV_BY_PURL: Final[dict[str, list[dict[str, Any]]]] = {
    LOG4J_PURL: [LOG4J_GHSA],
    EXAMPLE_PURL: [EXAMPLE_PYSEC, EXAMPLE_GHSA, EXAMPLE_MODERATE],
}
