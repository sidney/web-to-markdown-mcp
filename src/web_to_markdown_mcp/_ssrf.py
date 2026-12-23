"""SSRF guard for web-to-markdown-mcp: the URL check.

The fetcher is general-purpose (no domain allowlist), so an IP denylist is the
load-bearing control that stops it being used to reach internal services or
cloud-metadata endpoints. There are two layers:

  * _egress.py is the control. Every connection httpx and Chromium make goes
    through its proxy, which vets the address it is about to dial.
  * This module checks URLs before a request is made: the tool input, every
    httpx redirect hop, and the browser requests Chromium offers to
    page.route. It gives the caller a clear refusal and is a second layer. It
    cannot be the only one: it resolves names separately from the connection,
    and Chromium does not offer it every request.

Covers: non-http(s) schemes; literal and DNS-resolved addresses in any class
_egress.reason_disallowed rejects; IPv4-mapped, 6to4, Teredo and NAT64 IPv6
that embed a disallowed IPv4. Integer, hex, octal and short IPv4 forms are
resolved by getaddrinfo, exactly as the connection would resolve them, and the
resulting address is classified.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
import time
from urllib.parse import urlsplit

from ._egress import reason_disallowed

CACHE_TTL = float(os.environ.get("WTM_SSRF_CACHE_TTL", "60"))
_ALLOWED_SCHEMES = {"http", "https"}
_CACHE_MAX = 4096

# (host, port) -> (expiry_monotonic, reason_or_None)
_cache: dict[tuple[str, int], tuple[float, str | None]] = {}


class SSRFError(ValueError):
    """Raised when a URL or host is not allowed to be fetched."""


def _reason_disallowed(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Return a short reason if this address is in a blocked class, else None.
    One classifier for the guard and the egress proxy (see _egress.py)."""
    return reason_disallowed(ip)


def _as_literal_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse a host only if it is a canonical IP literal. Integer, hex, octal and
    short forms are deliberately NOT parsed here: they go to getaddrinfo, which
    reads them exactly as the connecting resolver will (inet_aton rules)."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


async def _resolve_reason(host: str, scheme: str, port: int) -> str | None:
    """Return a blocked-class reason for host, or None if all resolved
    addresses are allowed. Cached for CACHE_TTL seconds."""
    key = (host, port)
    now = time.monotonic()
    if len(_cache) > _CACHE_MAX:          # bounded: drop expired, then everything
        for k in [k for k, v in _cache.items() if v[0] <= now]:
            del _cache[k]
        if len(_cache) > _CACHE_MAX:
            _cache.clear()
    cached = _cache.get(key)
    if cached is not None and cached[0] > now:
        return cached[1]

    literal = _as_literal_ip(host)
    if literal is not None:
        reason = _reason_disallowed(literal)
        _cache[key] = (now + CACHE_TTL, reason)
        return reason

    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError) as exc:
        # Don't cache resolution failures; they're often transient.
        raise SSRFError(f"cannot resolve {host}: {exc}") from exc

    reason: str | None = None
    if not infos:
        reason = "unresolvable"
    for info in infos:
        r = _reason_disallowed(ipaddress.ip_address(info[4][0].split("%", 1)[0]))
        if r:
            reason = r  # reject if ANY resolved address is blocked
            break
    _cache[key] = (now + CACHE_TTL, reason)
    return reason


async def assert_url_allowed(url: str) -> None:
    """Raise SSRFError unless url is an http(s) URL whose host resolves
    entirely to public addresses. Safe to call on every hop / subresource."""
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in _ALLOWED_SCHEMES:
            raise SSRFError(f"scheme {parts.scheme!r} not allowed (http/https only)")
        host = parts.hostname
        port = parts.port or (443 if scheme == "https" else 80)
    except SSRFError:
        raise
    except ValueError as exc:               # bad port, unbalanced brackets, ...
        raise SSRFError(f"malformed URL: {exc}") from exc
    if not host:
        raise SSRFError("no host in URL")
    if not host.isascii():
        # The stdlib resolver (IDNA 2003) and httpx/Chromium (IDNA 2008 / UTS 46)
        # map some names differently. Callers canonicalise first (server.py).
        raise SSRFError("non-ASCII host; canonicalise the URL before vetting")
    reason = await _resolve_reason(host, scheme, port)
    if reason:
        raise SSRFError(f"{host} maps to a {reason} address")
