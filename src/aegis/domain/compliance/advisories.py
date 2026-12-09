"""Normalize OSV records and the CISA KEV catalog into one Advisory model (ADR-013).

Pure functions over already-fetched JSON: the adapter does the HTTP, this module decides what
the data means. A record that no longer has the fields we rely on raises
AdvisoryFeedUnavailableError, so upstream schema drift fails closed instead of silently
dropping findings (the daily feed canary exercises exactly these parsers).

OSV often returns several records for one vulnerability (a GitHub advisory and a PyPA record
both aliasing one CVE). Records are merged with union-find over their ids and aliases, so one
vulnerability yields one finding; the canonical id is the lowest CVE alias, else the lowest
OSV id.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from aegis.domain.compliance.cvss import (
    SEVERITY_RANK,
    Severity,
    base_score,
    severity_for_score,
    severity_from_label,
)
from aegis.domain.compliance.sbom import normalize_package_name, purl_package_name
from aegis.domain.errors import AdvisoryFeedUnavailableError

ADVISORY_ID_PATTERN: Final = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$"
ADVISORY_ID_RE: Final = re.compile(ADVISORY_ID_PATTERN)
CVE_RE: Final = re.compile(r"^CVE-\d{4}-\d{4,}$")
KEV_CATALOG_URL: Final = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
SUMMARY_LIMIT: Final = 300
_CONTROL_CHARS: Final = re.compile(r"[\x00-\x1f\x7f-\x9f]+")
_WHITESPACE: Final = re.compile(r"\s+")


class KevStatus(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    cve_id: str
    date_added: date
    due_date: date | None
    known_ransomware_use: bool


class Advisory(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    advisory_id: str
    aliases: tuple[str, ...]
    summary: str
    severity: Severity
    cvss_vector: str | None
    cvss_score: float | None
    published_at: datetime | None
    fixed_versions: tuple[str, ...]
    kev: KevStatus | None
    citations: tuple[str, ...]

    def known_by(self, advisory_id: str) -> bool:
        return advisory_id == self.advisory_id or advisory_id in self.aliases


class AdvisoryMatch(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    component_purl: str
    advisory: Advisory


class SourceSnapshot(BaseModel):
    """Which feed data a dossier was computed from: recorded so it can be re-derived later."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    osv_queried_at: datetime
    kev_catalog_version: str
    kev_date_released: str
    kev_fetched_at: datetime
    kev_stale: bool
    purls_queried: int = Field(ge=0)
    osv_records: int = Field(ge=0)


class AdvisoryLookup(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    matches: tuple[AdvisoryMatch, ...]
    sources: SourceSnapshot


@dataclass(frozen=True, slots=True)
class KevCatalog:
    catalog_version: str
    date_released: str
    entries: Mapping[str, KevStatus]


@dataclass(frozen=True, slots=True)
class OsvRecord:
    record_id: str
    aliases: tuple[str, ...]
    summary: str
    published_at: datetime | None
    cvss_vector: str | None
    label_severity: Severity
    fixed: tuple[tuple[str, str], ...]  # (normalized package name, fixed version)

    def fixed_for(self, package: str | None) -> set[str]:
        return {version for name, version in self.fixed if package is not None and name == package}


# --------------------------------------------------------------------------- boundary models
class _OsvSeverityIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    type: str = Field(max_length=32)
    score: str = Field(max_length=512)


class _OsvEventIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    fixed: str | None = Field(default=None, max_length=256)


class _OsvRangeIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    events: list[_OsvEventIn] = Field(default_factory=list)


class _OsvPackageIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    ecosystem: str | None = Field(default=None, max_length=128)
    name: str | None = Field(default=None, max_length=1024)
    purl: str | None = Field(default=None, max_length=2048)


class _OsvAffectedIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    package: _OsvPackageIn | None = None
    ranges: list[_OsvRangeIn] = Field(default_factory=list)


class _OsvRecordIn(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str = Field(pattern=ADVISORY_ID_PATTERN)
    aliases: list[str] = Field(default_factory=list, max_length=512)
    summary: str | None = None
    published: str | None = Field(default=None, max_length=64)
    severity: list[_OsvSeverityIn] = Field(default_factory=list, max_length=32)
    affected: list[_OsvAffectedIn] = Field(default_factory=list)
    database_specific: dict[str, Any] | None = None


class _KevEntryIn(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    cve_id: str = Field(alias="cveID", pattern=r"^CVE-\d{4}-\d{4,}$")
    date_added: date = Field(alias="dateAdded")
    due_date: date | None = Field(default=None, alias="dueDate")
    known_ransomware: str | None = Field(
        default=None, alias="knownRansomwareCampaignUse", max_length=64
    )


class _KevCatalogIn(BaseModel):
    model_config = ConfigDict(extra="ignore", populate_by_name=True)

    catalog_version: str = Field(alias="catalogVersion", min_length=1, max_length=64)
    date_released: str = Field(alias="dateReleased", min_length=1, max_length=64)
    vulnerabilities: list[_KevEntryIn] = Field(min_length=1)


# --------------------------------------------------------------------------- parsers
def parse_kev_catalog(doc: object) -> KevCatalog:
    try:
        parsed = _KevCatalogIn.model_validate(doc)
    except ValidationError as exc:
        raise AdvisoryFeedUnavailableError("CISA KEV catalog failed its schema check") from exc
    entries: dict[str, KevStatus] = {}
    for entry in parsed.vulnerabilities:
        status = KevStatus(
            cve_id=entry.cve_id,
            date_added=entry.date_added,
            due_date=entry.due_date,
            known_ransomware_use=(entry.known_ransomware or "").strip().lower() == "known",
        )
        previous = entries.get(entry.cve_id)
        if previous is None or status.date_added < previous.date_added:
            entries[entry.cve_id] = status
    return KevCatalog(parsed.catalog_version, parsed.date_released, entries)


def parse_osv_record(doc: object) -> OsvRecord:
    try:
        parsed = _OsvRecordIn.model_validate(doc)
    except ValidationError as exc:
        raise AdvisoryFeedUnavailableError(
            "OSV vulnerability record failed its schema check"
        ) from exc
    vector = next(
        (
            s.score
            for s in parsed.severity
            if s.type == "CVSS_V3" and base_score(s.score) is not None
        ),
        None,
    )
    label = severity_from_label((parsed.database_specific or {}).get("severity"))
    fixed: set[tuple[str, str]] = set()
    for affected in parsed.affected:
        package = _affected_package_name(affected.package)
        if package is None:
            continue
        for rng in affected.ranges:
            fixed.update((package, event.fixed) for event in rng.events if event.fixed)
    return OsvRecord(
        record_id=parsed.id,
        aliases=tuple(sorted({a for a in parsed.aliases if ADVISORY_ID_RE.match(a)})),
        summary=_clean_text(parsed.summary or ""),
        published_at=_aware_utc_or_none(parsed.published),
        cvss_vector=vector,
        label_severity=label,
        fixed=tuple(sorted(fixed)),
    )


def merge_records(
    component_purl: str, records: Sequence[OsvRecord], kev: KevCatalog
) -> list[Advisory]:
    """One Advisory per distinct vulnerability among the records matched to one component."""
    parent: dict[str, str] = {}

    def find(node: str) -> str:
        parent.setdefault(node, node)
        while parent[node] != node:
            parent[node] = parent[parent[node]]
            node = parent[node]
        return node

    def union(a: str, b: str) -> None:
        root_a, root_b = find(a), find(b)
        if root_a != root_b:
            parent[max(root_a, root_b)] = min(root_a, root_b)

    for record in records:
        for alias in record.aliases:
            union(record.record_id, alias)
    groups: dict[str, list[OsvRecord]] = {}
    for record in records:
        groups.setdefault(find(record.record_id), []).append(record)

    package = purl_package_name(component_purl)
    advisories = [_merge_group(group, package, kev) for group in groups.values()]
    return sorted(advisories, key=lambda adv: adv.advisory_id)


def _merge_group(group: list[OsvRecord], package: str | None, kev: KevCatalog) -> Advisory:
    group = sorted(group, key=lambda r: (not r.record_id.startswith("GHSA-"), r.record_id))
    record_ids = sorted(r.record_id for r in group)
    names = set(record_ids).union(*(r.aliases for r in group))
    cves = sorted(n for n in names if CVE_RE.match(n))
    canonical = cves[0] if cves else record_ids[0]

    scored = sorted(
        (
            (score, r.cvss_vector)
            for r in group
            if r.cvss_vector is not None
            for score in [base_score(r.cvss_vector)]
            if score is not None
        ),
        key=lambda item: (-item[0], item[1]),
    )
    if scored:
        cvss_score, cvss_vector = scored[0]
        severity = severity_for_score(cvss_score)
    else:
        cvss_score, cvss_vector = None, None
        severity = min((r.label_severity for r in group), key=SEVERITY_RANK.__getitem__)

    kev_hits = sorted(
        (kev.entries[cve] for cve in cves if cve in kev.entries), key=lambda k: k.date_added
    )
    published = [r.published_at for r in group if r.published_at is not None]
    citations = [f"https://osv.dev/vulnerability/{rid}" for rid in record_ids]
    citations += [f"https://nvd.nist.gov/vuln/detail/{cve}" for cve in cves]
    if kev_hits:
        citations.append(KEV_CATALOG_URL)
    return Advisory(
        advisory_id=canonical,
        aliases=tuple(sorted(names - {canonical})),
        summary=next((r.summary for r in group if r.summary), ""),
        severity=severity,
        cvss_vector=cvss_vector,
        cvss_score=cvss_score,
        published_at=min(published) if published else None,
        fixed_versions=tuple(sorted(set().union(*(r.fixed_for(package) for r in group)))),
        kev=kev_hits[0] if kev_hits else None,
        citations=tuple(citations),
    )


def _affected_package_name(package: _OsvPackageIn | None) -> str | None:
    if package is None:
        return None
    if package.purl:
        from_purl = purl_package_name(package.purl)
        if from_purl is not None:
            return from_purl
    if not package.name:
        return None
    kind = "pypi" if (package.ecosystem or "").lower() == "pypi" else (package.ecosystem or "")
    return normalize_package_name(kind.lower(), package.name)


def _clean_text(text: str, limit: int = SUMMARY_LIMIT) -> str:
    collapsed = _WHITESPACE.sub(" ", _CONTROL_CHARS.sub(" ", text)).strip()
    return collapsed if len(collapsed) <= limit else collapsed[: limit - 1].rstrip() + "…"


def _aware_utc_or_none(value: str | None) -> datetime | None:
    """Feed timestamps are informational here: a naive or malformed one becomes unknown."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.astimezone(UTC) if parsed.tzinfo is not None else None


def unique_ids(values: Iterable[str]) -> list[str]:
    """Order-preserving de-duplication of advisory ids that pass the id pattern."""
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        if value not in seen and ADVISORY_ID_RE.match(value):
            seen.add(value)
            out.append(value)
    return out
