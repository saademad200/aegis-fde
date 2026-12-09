from __future__ import annotations

import hashlib
import json
from datetime import UTC, date, datetime

import pytest
from compliance_data import (
    CLEAN_PURL,
    EXAMPLE_GHSA,
    EXAMPLE_MODERATE,
    EXAMPLE_PURL,
    EXAMPLE_PYSEC,
    HOSTILE_SUMMARY,
    LOG4J_GHSA,
    LOG4J_PURL,
    cyclonedx_sbom,
    kev_catalog,
    spdx_sbom,
)

from aegis.domain.compliance.advisories import (
    KEV_CATALOG_URL,
    merge_records,
    parse_kev_catalog,
    parse_osv_record,
)
from aegis.domain.compliance.cvss import (
    Severity,
    base_score,
    severity_for_score,
    severity_from_label,
)
from aegis.domain.compliance.sbom import (
    MAX_SBOM_COMPONENTS,
    SbomComponent,
    SbomFormat,
    normalize_purl,
    parse_sbom,
    purl_package_name,
    query_purl,
)
from aegis.domain.errors import AdvisoryFeedUnavailableError, ComplianceInputError

TODAY = date(2026, 12, 9)


# --------------------------------------------------------------------------- SBOM
def test_cyclonedx_components_are_flattened_in_document_order() -> None:
    text = cyclonedx_sbom()
    sbom = parse_sbom(text)
    assert sbom.format is SbomFormat.CYCLONEDX
    assert sbom.spec_version == "1.5"
    assert sbom.document_sha256 == hashlib.sha256(text.encode()).hexdigest()
    assert [c.name for c in sbom.components] == [
        "log4j-core",
        "examplelib",
        "clean-lib",
        "vendored-blob",
    ]
    assert [query_purl(c) for c in sbom.components] == [
        LOG4J_PURL,
        EXAMPLE_PURL,
        CLEAN_PURL,  # qualifiers dropped: OSV matches on type/name@version
        None,  # no purl: cannot be matched, reported as an identity gap
    ]


def test_spdx_purls_come_from_external_refs() -> None:
    sbom = parse_sbom(spdx_sbom())
    assert sbom.format is SbomFormat.SPDX
    assert sbom.spec_version == "SPDX-2.3"
    assert [query_purl(c) for c in sbom.components] == [LOG4J_PURL, None]
    assert sbom.components[0].bom_ref == "SPDXRef-log4j"


def test_byte_order_mark_is_accepted_but_hashed_as_submitted() -> None:
    text = "﻿" + cyclonedx_sbom()
    sbom = parse_sbom(text)
    assert len(sbom.components) == 4
    assert sbom.document_sha256 == hashlib.sha256(text.encode()).hexdigest()


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("{not json TOPSECRET", "not valid JSON"),
        ("[]", "must be a JSON object"),
        ('{"bomFormat": "CycloneDX", "specVersion": "2.0"}', "specVersion"),
        ('{"spdxVersion": "SPDX-2.1"}', "spdxVersion"),
        ('{"@context": "https://spdx.org/rdf/3.0.0/spdx-context.jsonld"}', "SPDX 3"),
        ('{"hello": "world"}', "Unrecognised SBOM"),
        ('{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": {}}', "JSON array"),
        ('{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"v": 1}]}', "#1"),
    ],
)
def test_bad_sboms_fail_with_a_message_that_never_echoes_input(text: str, message: str) -> None:
    with pytest.raises(ComplianceInputError, match=message) as caught:
        parse_sbom(text)
    assert "TOPSECRET" not in str(caught.value)


def test_nesting_and_size_are_bounded() -> None:
    node: dict[str, object] = {"name": "leaf"}
    for depth in range(40):
        node = {"name": f"n{depth}", "components": [node]}
    deep = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [node]}
    with pytest.raises(ComplianceInputError, match="nest deeper"):
        parse_sbom(json.dumps(deep))

    many = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [{"name": f"c{i}"} for i in range(MAX_SBOM_COMPONENTS + 1)],
    }
    with pytest.raises(ComplianceInputError, match="exceeds"):
        parse_sbom(json.dumps(many))


def test_purl_helpers() -> None:
    assert purl_package_name(LOG4J_PURL) == "org.apache.logging.log4j:log4j-core"
    assert purl_package_name("pkg:npm/%40angular/core@17.0.0") == "@angular/core"
    assert purl_package_name("pkg:pypi/Example_Lib.Two@1") == "example-lib-two"
    assert normalize_purl("PKG:x") is None
    assert normalize_purl("pkg:PyPI/requests") is None  # unversioned
    assert normalize_purl("pkg:PyPI/requests@2.0#sub") == "pkg:pypi/requests@2.0"
    versionless = SbomComponent(name="x", version="1.2", purl="pkg:pypi/x", bom_ref="a")
    assert query_purl(versionless) == "pkg:pypi/x@1.2"


# --------------------------------------------------------------------------- CVSS
@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9),
        ("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3),
        ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 4.6),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O", 9.8),  # temporal ignored
    ],
)
def test_cvss_v3_base_scores_match_the_specification(vector: str, score: float) -> None:
    assert base_score(vector) == score


@pytest.mark.parametrize(
    "vector",
    [
        "AV:N/AC:L/Au:N/C:P/I:P/A:P",  # CVSS v2
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",  # missing A
        "CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # duplicate
        "CVSS:3.1/AV:Q/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",  # unknown value
        "",
    ],
)
def test_unusable_vectors_score_none(vector: str) -> None:
    assert base_score(vector) is None


def test_severity_bands_and_labels() -> None:
    bands = [(0.0, "NONE"), (0.1, "LOW"), (3.9, "LOW"), (4.0, "MEDIUM"), (6.9, "MEDIUM")]
    bands += [(7.0, "HIGH"), (8.9, "HIGH"), (9.0, "CRITICAL"), (10.0, "CRITICAL")]
    for score, band in bands:
        assert severity_for_score(score).value == band
    assert severity_from_label("moderate") is Severity.MEDIUM
    assert severity_from_label("HIGH") is Severity.HIGH
    assert severity_from_label("bogus") is Severity.UNKNOWN
    assert severity_from_label(None) is Severity.UNKNOWN


# --------------------------------------------------------------------------- advisories
def test_kev_catalog_keeps_earliest_listing_and_parses_ransomware_flag() -> None:
    doc = kev_catalog(TODAY)
    later = dict(doc["vulnerabilities"][0], dateAdded="2022-01-01")
    doc["vulnerabilities"].append(later)
    catalog = parse_kev_catalog(doc)
    log4shell = catalog.entries["CVE-2021-44228"]
    assert log4shell.date_added == date(2021, 12, 10)
    assert log4shell.due_date == date(2021, 12, 24)
    assert log4shell.known_ransomware_use is True
    assert catalog.entries["CVE-2026-0001"].known_ransomware_use is False
    assert catalog.catalog_version == "2026.12.09"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.pop("catalogVersion"),
        lambda d: d.update(vulnerabilities=[]),
        lambda d: d["vulnerabilities"][0].update(cveID="not-a-cve"),
        lambda d: d["vulnerabilities"][0].pop("dateAdded"),
    ],
)
def test_kev_schema_drift_fails_closed(mutate: object) -> None:
    doc = kev_catalog(TODAY)
    mutate(doc)  # type: ignore[operator]
    with pytest.raises(AdvisoryFeedUnavailableError):
        parse_kev_catalog(doc)


def test_osv_record_parsing_sanitizes_untrusted_fields() -> None:
    record = parse_osv_record(
        {
            "id": "GHSA-xxxx-yyyy-zzzz",
            "aliases": ["CVE-2026-9999", "bad id with spaces", "../../etc/passwd"],
            "summary": "line one\n\x1b[31mline two\x00" + "x" * 400,
            "published": "2026-01-01T00:00:00",  # naive: treated as unknown
        }
    )
    assert record.aliases == ("CVE-2026-9999",)
    assert record.summary.startswith("line one [31mline two xxx")  # ESC gone, text inert
    assert "\x1b" not in record.summary and "\x00" not in record.summary
    assert len(record.summary) == 300 and record.summary.endswith("…")
    assert record.published_at is None
    assert record.label_severity is Severity.UNKNOWN


@pytest.mark.parametrize(
    "doc",
    [
        {"id": "../../etc/passwd"},
        {"id": "GHSA-1", "aliases": "CVE-2026-1"},
        {"summary": "no id"},
        {"id": "GHSA-1", "severity": [{"type": "CVSS_V3"}]},
    ],
)
def test_osv_schema_drift_fails_closed(doc: dict[str, object]) -> None:
    with pytest.raises(AdvisoryFeedUnavailableError):
        parse_osv_record(doc)


def test_records_aliasing_one_cve_merge_into_one_advisory() -> None:
    kev = parse_kev_catalog(kev_catalog(TODAY))
    records = [parse_osv_record(d) for d in (EXAMPLE_PYSEC, EXAMPLE_GHSA, EXAMPLE_MODERATE)]
    merged = merge_records(EXAMPLE_PURL, records, kev)
    assert [a.advisory_id for a in merged] == ["CVE-2026-0001", "GHSA-mmmm-nnnn-pppp"]

    cve, moderate = merged
    assert cve.aliases == ("GHSA-aaaa-bbbb-cccc", "PYSEC-2026-1")
    assert cve.summary == "Unsafe deserialization in examplelib"  # GitHub's summary preferred
    assert (cve.severity, cve.cvss_score) == (Severity.HIGH, 7.5)
    assert cve.fixed_versions == ("1.0.1",)  # "ExampleLib" normalizes to the purl's name
    assert cve.kev is not None and cve.kev.due_date == date(2026, 12, 22)
    assert cve.published_at == datetime(2026, 11, 30, 9, 0, tzinfo=UTC)
    assert cve.citations == (
        "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc",
        "https://osv.dev/vulnerability/PYSEC-2026-1",
        "https://nvd.nist.gov/vuln/detail/CVE-2026-0001",
        KEV_CATALOG_URL,
    )
    assert cve.known_by("PYSEC-2026-1") and not cve.known_by("CVE-2026-0002")

    assert (moderate.severity, moderate.cvss_score, moderate.kev) == (Severity.MEDIUM, None, None)
    assert moderate.summary == HOSTILE_SUMMARY  # kept verbatim; escaped only when rendered
    assert moderate.fixed_versions == ("1.2.0",)


def test_log4shell_is_critical_kev_listed_with_both_fix_lines() -> None:
    kev = parse_kev_catalog(kev_catalog(TODAY))
    (advisory,) = merge_records(LOG4J_PURL, [parse_osv_record(LOG4J_GHSA)], kev)
    assert advisory.advisory_id == "CVE-2021-44228"
    assert advisory.aliases == ("GHSA-jfh8-c2jp-5v3q",)
    assert (advisory.severity, advisory.cvss_score) == (Severity.CRITICAL, 10.0)
    assert advisory.fixed_versions == ("2.12.2", "2.15.0")
    assert advisory.kev is not None and advisory.kev.known_ransomware_use


def test_fixed_versions_ignore_other_packages() -> None:
    kev = parse_kev_catalog(kev_catalog(TODAY))
    (advisory,) = merge_records(CLEAN_PURL, [parse_osv_record(EXAMPLE_GHSA)], kev)
    assert advisory.fixed_versions == ()
