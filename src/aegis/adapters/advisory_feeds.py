"""Read-only advisory feeds: OSV.dev and the CISA KEV catalog (ADR-013).

`OsvKevAdvisoryFeed` is the only compliance code that touches the network. It can reach
exactly two hosts:
- `api.osv.dev`: one batched query per 500 purls, then one record per new (id, modified)
  pair, cached by that exact pair;
- `www.cisa.gov`: one conditional GET of the KEV catalog per hour, revalidated by ETag.

Redirects are never followed and every body is size-capped while streaming. Advisory ids taken
from responses are pattern-checked before they enter a URL path.

It fails closed. Any OSV failure, or a KEV failure with no catalog younger than 24 h in cache,
raises AdvisoryFeedUnavailableError, because an empty lookup would read as "no
vulnerabilities".
"""

from __future__ import annotations

import asyncio
import json
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any, Final
from urllib.parse import quote, urlparse

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from aegis.domain.compliance.advisories import (
    ADVISORY_ID_PATTERN,
    AdvisoryLookup,
    AdvisoryMatch,
    KevCatalog,
    OsvRecord,
    SourceSnapshot,
    merge_records,
    parse_kev_catalog,
    parse_osv_record,
)
from aegis.domain.errors import AdvisoryFeedUnavailableError, SecurityViolationError
from aegis.security.ssrf import validate_outbound_url

OSV_QUERYBATCH_URL: Final = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL: Final = "https://api.osv.dev/v1/vulns/{id}"
KEV_URL: Final = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
ALLOWED_FEED_HOSTS: Final = frozenset({"api.osv.dev", "www.cisa.gov"})
USER_AGENT: Final = "aegis-fde compliance-feed (read-only)"

OSV_BATCH_SIZE: Final = 500  # OSV accepts up to 1,000 queries per batch
OSV_MAX_PAGES: Final = 5
MAX_ADVISORY_RECORDS: Final = 2_000
DETAIL_CONCURRENCY: Final = 8
DETAIL_CACHE_SIZE: Final = 5_000
MAX_BATCH_BYTES: Final = 8 * 1024 * 1024
MAX_RECORD_BYTES: Final = 2 * 1024 * 1024
MAX_KEV_BYTES: Final = 16 * 1024 * 1024
REQUEST_TIMEOUT_S: Final = 15.0
KEV_TTL_S: Final = 3_600.0
KEV_MAX_STALE_S: Final = 86_400.0


def require_allowlisted(url: str) -> None:
    """Refuse any URL that is not HTTPS to a public address on one of the two feed hosts."""
    # resolve_dns stays off here on purpose: these URLs are module-level constants on a
    # two-host allowlist, never caller-supplied, so a DNS check would add a blocking lookup
    # to the async path for no gain. The non-constant partner-domain path (jwks_client, where
    # the host comes from an agent card) passes resolve_dns=True.
    validate_outbound_url(url)
    if (urlparse(url).hostname or "").lower() not in ALLOWED_FEED_HOSTS:
        raise SecurityViolationError("Advisory feed host is not allowlisted")


class _VulnRefOut(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str = Field(pattern=ADVISORY_ID_PATTERN)
    modified: str = Field(default="", max_length=64)


class _QueryResultOut(BaseModel):
    model_config = ConfigDict(extra="ignore")

    vulns: list[_VulnRefOut] = Field(default_factory=list)
    next_page_token: str | None = Field(default=None, max_length=4096)


class _QueryBatchOut(BaseModel):
    model_config = ConfigDict(extra="ignore")

    results: list[_QueryResultOut]


@dataclass(frozen=True, slots=True)
class _KevCache:
    catalog: KevCatalog
    etag: str | None
    fetched_at: datetime
    checked_monotonic: float


def _utc_now() -> datetime:
    return datetime.now(UTC)


class OsvKevAdvisoryFeed:
    def __init__(
        self,
        http: httpx.AsyncClient,
        *,
        clock: Callable[[], datetime] = _utc_now,
        monotonic: Callable[[], float] = time.monotonic,
        kev_ttl_s: float = KEV_TTL_S,
        kev_max_stale_s: float = KEV_MAX_STALE_S,
    ) -> None:
        self._http = http
        self._clock = clock
        self._monotonic = monotonic
        self._kev_ttl = kev_ttl_s
        self._kev_max_stale = kev_max_stale_s
        self._kev: _KevCache | None = None
        self._kev_lock = asyncio.Lock()
        self._records: OrderedDict[tuple[str, str], OsvRecord] = OrderedDict()

    async def lookup(self, purls: Sequence[str]) -> AdvisoryLookup:
        kev, stale = await self._kev_catalog()
        queried_at = self._clock()
        refs = await self._query_batch(purls)
        keys = sorted({ref for found in refs.values() for ref in found})
        if len(keys) > MAX_ADVISORY_RECORDS:
            raise AdvisoryFeedUnavailableError(
                f"SBOM matches more than {MAX_ADVISORY_RECORDS} advisory records; split it"
            )
        records = await self._records_for(keys)
        matches = [
            AdvisoryMatch(component_purl=purl, advisory=advisory)
            for purl in sorted(refs)
            for advisory in merge_records(purl, [records[key] for key in refs[purl]], kev.catalog)
        ]
        return AdvisoryLookup(
            matches=tuple(matches),
            sources=SourceSnapshot(
                osv_queried_at=queried_at,
                kev_catalog_version=kev.catalog.catalog_version,
                kev_date_released=kev.catalog.date_released,
                kev_fetched_at=kev.fetched_at,
                kev_stale=stale,
                purls_queried=len(purls),
                osv_records=len(keys),
            ),
        )

    async def kev_snapshot(self) -> tuple[KevCatalog, bool]:
        """The KEV catalog in use and whether it is a stale cache (for the feed canary)."""
        cache, stale = await self._kev_catalog()
        return cache.catalog, stale

    # ------------------------------------------------------------------- OSV
    async def _query_batch(self, purls: Sequence[str]) -> dict[str, list[tuple[str, str]]]:
        refs: dict[str, list[tuple[str, str]]] = {purl: [] for purl in purls}
        for start in range(0, len(purls), OSV_BATCH_SIZE):
            chunk = list(purls[start : start + OSV_BATCH_SIZE])
            pending: dict[int, str | None] = dict.fromkeys(range(len(chunk)))
            for _ in range(OSV_MAX_PAGES):
                order = list(pending)
                queries: list[dict[str, Any]] = []
                for index in order:
                    query: dict[str, Any] = {"package": {"purl": chunk[index]}}
                    if pending[index]:
                        query["page_token"] = pending[index]
                    queries.append(query)
                body = await self._json(
                    "POST", OSV_QUERYBATCH_URL, MAX_BATCH_BYTES, {"queries": queries}
                )
                try:
                    parsed = _QueryBatchOut.model_validate(body)
                except ValidationError as exc:
                    raise AdvisoryFeedUnavailableError(
                        "OSV querybatch failed its schema check"
                    ) from exc
                if len(parsed.results) != len(order):
                    raise AdvisoryFeedUnavailableError("OSV querybatch returned a misaligned batch")
                pending = {}
                for index, result in zip(order, parsed.results, strict=True):
                    refs[chunk[index]].extend((v.id, v.modified) for v in result.vulns)
                    if result.next_page_token:
                        pending[index] = result.next_page_token
                if not pending:
                    break
            else:
                raise AdvisoryFeedUnavailableError("OSV pagination did not finish")
        return {purl: sorted(set(found)) for purl, found in refs.items()}

    async def _records_for(
        self, keys: Sequence[tuple[str, str]]
    ) -> dict[tuple[str, str], OsvRecord]:
        found: dict[tuple[str, str], OsvRecord] = {}
        missing: list[tuple[str, str]] = []
        for key in keys:
            cached = self._records.get(key)
            if cached is not None:
                self._records.move_to_end(key)
                found[key] = cached
            else:
                missing.append(key)
        gate = asyncio.Semaphore(DETAIL_CONCURRENCY)

        async def fetch(key: tuple[str, str]) -> None:
            async with gate:
                url = OSV_VULN_URL.format(id=quote(key[0], safe=""))
                record = parse_osv_record(await self._json("GET", url, MAX_RECORD_BYTES))
            if record.record_id != key[0]:
                raise AdvisoryFeedUnavailableError("OSV returned a different record than requested")
            found[key] = record

        try:
            async with asyncio.TaskGroup() as group:
                for key in missing:
                    group.create_task(fetch(key))
        except* AdvisoryFeedUnavailableError as errors:
            raise errors.exceptions[0] from None
        for key in missing:
            self._records[key] = found[key]
        while len(self._records) > DETAIL_CACHE_SIZE:
            self._records.popitem(last=False)
        return found

    # ------------------------------------------------------------------- KEV
    async def _kev_catalog(self) -> tuple[_KevCache, bool]:
        async with self._kev_lock:
            now = self._monotonic()
            cache = self._kev
            if cache is not None and now - cache.checked_monotonic < self._kev_ttl:
                return cache, False
            try:
                headers = {"If-None-Match": cache.etag} if cache is not None and cache.etag else {}
                status, response_headers, raw = await self._request(
                    "GET", KEV_URL, MAX_KEV_BYTES, headers=headers, allow_not_modified=True
                )
                if status == 304 and cache is not None:
                    self._kev = replace(cache, checked_monotonic=now)
                else:
                    self._kev = _KevCache(
                        catalog=parse_kev_catalog(_decode(raw)),
                        etag=response_headers.get("etag"),
                        fetched_at=self._clock(),
                        checked_monotonic=now,
                    )
                return self._kev, False
            except AdvisoryFeedUnavailableError:
                if cache is not None and now - cache.checked_monotonic < self._kev_max_stale:
                    return cache, True
                raise

    # ------------------------------------------------------------------- HTTP
    async def _json(
        self, method: str, url: str, max_bytes: int, json_body: Mapping[str, Any] | None = None
    ) -> Any:
        _, _, raw = await self._request(method, url, max_bytes, json_body=json_body)
        return _decode(raw)

    async def _request(
        self,
        method: str,
        url: str,
        max_bytes: int,
        *,
        headers: Mapping[str, str] | None = None,
        json_body: Mapping[str, Any] | None = None,
        allow_not_modified: bool = False,
    ) -> tuple[int, httpx.Headers, bytes]:
        require_allowlisted(url)
        host = urlparse(url).hostname
        try:
            async with self._http.stream(
                method,
                url,
                headers={"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})},
                json=json_body,
                follow_redirects=False,
                timeout=httpx.Timeout(REQUEST_TIMEOUT_S),
            ) as response:
                if response.status_code == 304 and allow_not_modified:
                    return 304, response.headers, b""
                if response.status_code != 200:
                    raise AdvisoryFeedUnavailableError(
                        f"{host} returned HTTP {response.status_code}"
                    )
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > max_bytes:
                        raise AdvisoryFeedUnavailableError(
                            f"{host} response exceeds {max_bytes} bytes"
                        )
                return 200, response.headers, bytes(body)
        except httpx.HTTPError as exc:
            raise AdvisoryFeedUnavailableError(
                f"{host} request failed: {type(exc).__name__}"
            ) from exc


def _decode(raw: bytes) -> Any:
    try:
        return json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise AdvisoryFeedUnavailableError("Advisory feed returned invalid JSON") from exc


class UnavailableAdvisoryFeed:
    """Wired when feeds are disabled: compliance requests fail with 503, never 'no findings'."""

    async def lookup(self, purls: Sequence[str]) -> AdvisoryLookup:
        raise AdvisoryFeedUnavailableError("Advisory feeds are disabled (AEGIS_ADVISORY_FEED)")


class InMemoryAdvisoryFeed:
    """Offline feed for tests and demos, built through the same parsers as the live feed."""

    def __init__(
        self,
        osv_records_by_purl: Mapping[str, Sequence[Mapping[str, Any]]],
        kev_catalog: Mapping[str, Any],
        *,
        clock: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._records = {
            purl: [parse_osv_record(dict(doc)) for doc in docs]
            for purl, docs in osv_records_by_purl.items()
        }
        self._kev = parse_kev_catalog(dict(kev_catalog))
        self._clock = clock
        self.calls: list[tuple[str, ...]] = []

    async def lookup(self, purls: Sequence[str]) -> AdvisoryLookup:
        self.calls.append(tuple(purls))
        now = self._clock()
        matches = [
            AdvisoryMatch(component_purl=purl, advisory=advisory)
            for purl in sorted(purls)
            for advisory in merge_records(purl, self._records.get(purl, []), self._kev)
        ]
        return AdvisoryLookup(
            matches=tuple(matches),
            sources=SourceSnapshot(
                osv_queried_at=now,
                kev_catalog_version=self._kev.catalog_version,
                kev_date_released=self._kev.date_released,
                kev_fetched_at=now,
                kev_stale=False,
                purls_queried=len(purls),
                osv_records=sum(len(self._records.get(p, [])) for p in purls),
            ),
        )
