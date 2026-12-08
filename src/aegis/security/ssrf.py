from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

from aegis.domain.errors import SecurityViolationError

BLOCKED_HOSTS = frozenset({"localhost", "metadata.google.internal", "169.254.169.254"})


def validate_outbound_url(url: str, resolve_dns: bool = False) -> str:
    """Block non-HTTPS schemes, loopback, RFC 1918 private networks, and cloud metadata IPs."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise SecurityViolationError("Only HTTPS outbound URLs are permitted")
    if not parsed.hostname:
        raise SecurityViolationError("URL must contain a valid hostname")

    host = parsed.hostname.lower()
    if host in BLOCKED_HOSTS:
        raise SecurityViolationError(f"Blocked internal host: {host}")

    _reject_if_private_ip(host)

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443, proto=socket.IPPROTO_TCP)
        except socket.gaierror as exc:
            raise SecurityViolationError(f"DNS resolution failed for {host}") from exc
        for info in infos:
            ip_str = str(info[4][0])
            _reject_if_private_ip(ip_str)

    return url


def _reject_if_private_ip(host_or_ip: str) -> None:
    try:
        ip_obj = ipaddress.ip_address(host_or_ip)
    except ValueError:
        return
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        raise SecurityViolationError(f"Blocked non-public IP address: {host_or_ip}")
