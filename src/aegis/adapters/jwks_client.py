"""Fetch and cache other organizations' published JWKS for A2A card verification (ADR-012)."""

from __future__ import annotations

import asyncio
import json
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Final

import httpx

from aegis.domain.errors import SecurityViolationError
from aegis.security.jws import Jwks, jwks_from_json, jwks_url_for
from aegis.security.ssrf import validate_outbound_url

MAX_JWKS_BYTES: Final = 64 * 1024
DEFAULT_TTL_S: Final = 300.0
FAILURE_TTL_S: Final = 30.0
MAX_DOMAINS: Final = 1_000


class HttpJwksClient:
    """`TrustedKeySource` over HTTPS. Fails closed: any error means no trusted keys.

    Only `https://{domain}/.well-known/jwks.json` is ever requested; redirects are not
    followed (a redirect could move trust to another host); bodies over 64 KB are refused;
    the host must resolve to public addresses only. Results, including failures, are cached
    per domain, so a burst of cards from one domain costs one fetch.
    """

    def __init__(
        self,
        http: httpx.AsyncClient,
        *,
        ttl_s: float = DEFAULT_TTL_S,
        resolve_dns: bool = True,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._http = http
        self._ttl = ttl_s
        self._resolve_dns = resolve_dns
        self._clock = clock
        self._cache: OrderedDict[str, tuple[float, Jwks | None]] = OrderedDict()

    async def jwks_for_domain(self, domain: str) -> Jwks:
        now = self._clock()
        cached = self._cache.get(domain)
        if cached is not None and cached[0] > now:
            self._cache.move_to_end(domain)
            return _or_raise(cached[1], domain)
        try:
            jwks: Jwks | None = await self._fetch(domain)
            expires = now + self._ttl
        except SecurityViolationError:
            jwks, expires = None, now + min(self._ttl, FAILURE_TTL_S)
        self._cache[domain] = (expires, jwks)
        self._cache.move_to_end(domain)
        while len(self._cache) > MAX_DOMAINS:
            self._cache.popitem(last=False)
        return _or_raise(jwks, domain)

    async def _fetch(self, domain: str) -> Jwks:
        url = jwks_url_for(domain)
        await asyncio.to_thread(validate_outbound_url, url, self._resolve_dns)
        try:
            async with self._http.stream(
                "GET",
                url,
                headers={"Accept": "application/jwk-set+json, application/json"},
                follow_redirects=False,
                timeout=httpx.Timeout(5.0),
            ) as response:
                if response.status_code != 200:
                    raise SecurityViolationError(f"JWKS fetch returned {response.status_code}")
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    body.extend(chunk)
                    if len(body) > MAX_JWKS_BYTES:
                        raise SecurityViolationError("JWKS response exceeds 64 KB")
        except httpx.HTTPError as exc:
            raise SecurityViolationError(f"JWKS fetch failed: {type(exc).__name__}") from exc
        try:
            jwks = jwks_from_json(json.loads(body))
        except (ValueError, TypeError) as exc:
            raise SecurityViolationError("JWKS response is not a valid key set") from exc
        if not jwks.keys:
            raise SecurityViolationError("JWKS contains no Ed25519 signing keys")
        return jwks


def _or_raise(jwks: Jwks | None, domain: str) -> Jwks:
    if jwks is None:
        raise SecurityViolationError(f"No trusted keys available for {domain}")
    return jwks
