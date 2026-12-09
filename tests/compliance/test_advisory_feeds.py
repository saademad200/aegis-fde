from __future__ import annotations

import json
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest
import respx
from compliance_data import CLEAN_PURL, EXAMPLE_PURL, LOG4J_PURL, OSV_BY_PURL, kev_catalog

from aegis.adapters import advisory_feeds as feeds
from aegis.adapters.advisory_feeds import (
    KEV_URL,
    OSV_QUERYBATCH_URL,
    USER_AGENT,
    OsvKevAdvisoryFeed,
    require_allowlisted,
)
from aegis.domain.errors import AdvisoryFeedUnavailableError, SecurityViolationError

NOW = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
RECORDS: dict[str, dict[str, Any]] = {
    doc["id"]: doc for docs in OSV_BY_PURL.values() for doc in docs
}
VULN_ROUTE = r"^https://api\.osv\.dev/v1/vulns/(?P<vid>[^/]+)$"


def _batch_handler(
    index: dict[str, list[dict[str, str]]] | None = None,
) -> Any:
    refs = index or {
        purl: [{"id": d["id"], "modified": d["modified"]} for d in docs]
        for purl, docs in OSV_BY_PURL.items()
    }

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["User-Agent"] == USER_AGENT
        queries = json.loads(request.content)["queries"]
        results = [
            {"vulns": refs[q["package"]["purl"]]} if q["package"]["purl"] in refs else {}
            for q in queries
        ]
        return httpx.Response(200, json={"results": results})

    return handler


def _vuln_handler(request: httpx.Request, vid: str) -> httpx.Response:
    return httpx.Response(200, json=RECORDS[vid]) if vid in RECORDS else httpx.Response(404)


class Clock:
    def __init__(self) -> None:
        self.t = 1_000.0

    def __call__(self) -> float:
        return self.t


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as mock:
        yield mock


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient() as http:
        yield http


@pytest.fixture
def ticker() -> Clock:
    return Clock()


@pytest.fixture
def feed(client: httpx.AsyncClient, ticker: Clock) -> OsvKevAdvisoryFeed:
    return OsvKevAdvisoryFeed(client, clock=lambda: NOW, monotonic=ticker)


def _standard_routes(router: respx.MockRouter) -> tuple[respx.Route, respx.Route, respx.Route]:
    batch = router.post(OSV_QUERYBATCH_URL).mock(side_effect=_batch_handler())
    vulns = router.get(url__regex=VULN_ROUTE).mock(side_effect=_vuln_handler)
    kev = router.get(KEV_URL).mock(
        return_value=httpx.Response(200, json=kev_catalog(NOW.date()), headers={"ETag": '"v1"'})
    )
    return batch, vulns, kev


async def test_lookup_merges_feeds_and_caches_records_and_kev(
    router: respx.MockRouter, feed: OsvKevAdvisoryFeed
) -> None:
    batch, vulns, kev = _standard_routes(router)
    lookup = await feed.lookup([LOG4J_PURL, EXAMPLE_PURL, CLEAN_PURL])
    assert [(m.component_purl, m.advisory.advisory_id) for m in lookup.matches] == [
        (LOG4J_PURL, "CVE-2021-44228"),  # purls in sorted order: maven < pypi
        (EXAMPLE_PURL, "CVE-2026-0001"),
        (EXAMPLE_PURL, "GHSA-mmmm-nnnn-pppp"),
    ]
    assert lookup.sources.osv_records == 4
    assert lookup.sources.purls_queried == 3
    assert lookup.sources.kev_catalog_version == "2026.12.09"
    assert lookup.sources.kev_stale is False
    assert (batch.call_count, vulns.call_count, kev.call_count) == (1, 4, 1)

    await feed.lookup([LOG4J_PURL, EXAMPLE_PURL, CLEAN_PURL])
    assert (batch.call_count, vulns.call_count, kev.call_count) == (2, 4, 1)  # cached


async def test_a_modified_record_is_fetched_again(
    router: respx.MockRouter, feed: OsvKevAdvisoryFeed
) -> None:
    _, vulns, _ = _standard_routes(router)
    await feed.lookup([LOG4J_PURL])
    router.post(OSV_QUERYBATCH_URL).mock(
        side_effect=_batch_handler(
            {LOG4J_PURL: [{"id": "GHSA-jfh8-c2jp-5v3q", "modified": "2026-12-09T00:00:00Z"}]}
        )
    )
    await feed.lookup([LOG4J_PURL])
    assert vulns.call_count == 2


async def test_kev_is_revalidated_by_etag_then_served_stale_for_at_most_a_day(
    router: respx.MockRouter, feed: OsvKevAdvisoryFeed, ticker: Clock
) -> None:
    _, _, kev = _standard_routes(router)
    await feed.lookup([LOG4J_PURL])

    conditional: list[str | None] = []

    def revalidate(request: httpx.Request) -> httpx.Response:
        conditional.append(request.headers.get("If-None-Match"))
        return httpx.Response(304)

    ticker.t += feeds.KEV_TTL_S + 1
    kev.mock(side_effect=revalidate)
    assert (await feed.lookup([LOG4J_PURL])).sources.kev_stale is False
    assert conditional == ['"v1"']
    await feed.lookup([LOG4J_PURL])  # a 304 restarts the TTL
    assert conditional == ['"v1"']

    ticker.t += feeds.KEV_TTL_S + 1
    kev.mock(side_effect=None, return_value=httpx.Response(503))
    stale = await feed.lookup([LOG4J_PURL])
    assert stale.sources.kev_stale is True
    assert stale.matches[0].advisory.kev is not None

    ticker.t += feeds.KEV_MAX_STALE_S
    with pytest.raises(AdvisoryFeedUnavailableError, match="HTTP 503"):
        await feed.lookup([LOG4J_PURL])


async def test_no_kev_catalog_means_no_dossier(
    router: respx.MockRouter, feed: OsvKevAdvisoryFeed
) -> None:
    router.get(KEV_URL).mock(side_effect=httpx.ConnectError("unreachable"))
    with pytest.raises(AdvisoryFeedUnavailableError, match="ConnectError"):
        await feed.lookup([LOG4J_PURL])


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(500),
        httpx.Response(302, headers={"Location": "https://evil.example/steal"}),
        httpx.Response(200, content=b"{not json"),
        httpx.Response(200, json={"results": []}),  # misaligned with the queries sent
        httpx.Response(200, json={"results": [{"vulns": [{"id": "../../admin"}]}]}),
        httpx.Response(200, json={"unexpected": True}),
    ],
)
async def test_osv_batch_failures_fail_closed(
    router: respx.MockRouter, feed: OsvKevAdvisoryFeed, response: httpx.Response
) -> None:
    _, vulns, _ = _standard_routes(router)
    router.post(OSV_QUERYBATCH_URL).mock(return_value=response)
    with pytest.raises(AdvisoryFeedUnavailableError):
        await feed.lookup([LOG4J_PURL])
    assert vulns.call_count == 0  # nothing else was requested, least of all a crafted path


async def test_one_failed_record_fails_the_whole_lookup(
    router: respx.MockRouter, feed: OsvKevAdvisoryFeed
) -> None:
    _, vulns, _ = _standard_routes(router)

    def swapped(request: httpx.Request, vid: str) -> httpx.Response:
        if vid == "GHSA-mmmm-nnnn-pppp":
            return httpx.Response(200, json=RECORDS["GHSA-aaaa-bbbb-cccc"])
        return _vuln_handler(request, vid)

    vulns.mock(side_effect=swapped)
    with pytest.raises(AdvisoryFeedUnavailableError, match="different record"):
        await feed.lookup([EXAMPLE_PURL])


async def test_oversized_bodies_are_cut_off_while_streaming(
    router: respx.MockRouter, feed: OsvKevAdvisoryFeed, monkeypatch: pytest.MonkeyPatch
) -> None:
    _standard_routes(router)
    monkeypatch.setattr(feeds, "MAX_RECORD_BYTES", 64)
    with pytest.raises(AdvisoryFeedUnavailableError, match="exceeds 64 bytes"):
        await feed.lookup([LOG4J_PURL])


async def test_pagination_follows_tokens_per_query(
    router: respx.MockRouter, feed: OsvKevAdvisoryFeed
) -> None:
    _, vulns, _ = _standard_routes(router)
    seen: list[list[dict[str, Any]]] = []

    def paged(request: httpx.Request) -> httpx.Response:
        queries = json.loads(request.content)["queries"]
        seen.append(queries)
        if len(seen) == 1:
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "vulns": [{"id": "PYSEC-2026-1", "modified": "m"}],
                            "next_page_token": "t",
                        },
                        {},
                    ]
                },
            )
        return httpx.Response(
            200, json={"results": [{"vulns": [{"id": "GHSA-aaaa-bbbb-cccc", "modified": "m"}]}]}
        )

    router.post(OSV_QUERYBATCH_URL).mock(side_effect=paged)
    lookup = await feed.lookup([EXAMPLE_PURL, CLEAN_PURL])
    assert seen[1] == [{"package": {"purl": EXAMPLE_PURL}, "page_token": "t"}]
    assert [m.advisory.advisory_id for m in lookup.matches] == ["CVE-2026-0001"]
    assert vulns.call_count == 2


async def test_endless_pagination_is_cut_off(
    router: respx.MockRouter, feed: OsvKevAdvisoryFeed
) -> None:
    _standard_routes(router)
    router.post(OSV_QUERYBATCH_URL).mock(
        return_value=httpx.Response(200, json={"results": [{"next_page_token": "again"}]})
    )
    with pytest.raises(AdvisoryFeedUnavailableError, match="pagination"):
        await feed.lookup([LOG4J_PURL])


async def test_too_many_records_asks_for_a_smaller_sbom(
    router: respx.MockRouter, feed: OsvKevAdvisoryFeed, monkeypatch: pytest.MonkeyPatch
) -> None:
    _standard_routes(router)
    monkeypatch.setattr(feeds, "MAX_ADVISORY_RECORDS", 1)
    with pytest.raises(AdvisoryFeedUnavailableError, match="split it"):
        await feed.lookup([EXAMPLE_PURL])


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/v1/querybatch",
        "http://api.osv.dev/v1/querybatch",
        "https://127.0.0.1/v1/querybatch",
        "https://169.254.169.254/latest/meta-data",
        "https://api.osv.dev.evil.example/v1/querybatch",
    ],
)
def test_only_the_two_feed_hosts_are_reachable(url: str) -> None:
    with pytest.raises(SecurityViolationError):
        require_allowlisted(url)


def test_feed_module_names_no_other_host() -> None:
    from urllib.parse import urlparse

    urls = [feeds.OSV_QUERYBATCH_URL, feeds.OSV_VULN_URL.format(id="x"), feeds.KEV_URL]
    assert {urlparse(u).hostname for u in urls} == set(feeds.ALLOWED_FEED_HOSTS)
    for url in urls:
        require_allowlisted(url)
