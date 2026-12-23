"""Egress proxy for web-to-markdown-mcp.

A loopback-only forward proxy that is the single place where an outbound
connection is authorised. For every request (absolute-URI HTTP or CONNECT) it

  1. resolves the host itself, once;
  2. classifies every resolved address (never the host *string*);
  3. connects to the vetted address literally, so nothing re-resolves.

httpx and Chromium are both pointed at it. Because the check is on the socket
address that is actually dialled, URL-parser differences, redirects, popups,
workers, WebSockets, prefetch/prerender and DNS rebinding all collapse into
the same decision.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
from collections import deque
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

_SITE_LOCAL = ipaddress.ip_network("fec0::/10")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_HOP = {b"proxy-connection", b"proxy-authorization", b"connection", b"keep-alive"}
MAX_HEAD = 64 * 1024


def reason_disallowed(ip) -> str | None:
    if ip.version == 6:
        emb = ip.ipv4_mapped or ip.sixtofour
        if emb is None and ip.teredo is not None:
            emb = ip.teredo[1]
        if emb is None and ip in _NAT64:
            emb = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if emb is not None:
            return reason_disallowed(emb)
        if ip in _SITE_LOCAL:
            return "site-local"
    if ip.is_loopback:
        return "loopback"
    if ip.is_link_local:        # 169.254.0.0/16 (cloud metadata), fe80::/10
        return "link-local"
    if ip.is_private:
        return "private"
    if ip.is_reserved:
        return "reserved"
    if ip.is_multicast:
        return "multicast"
    if ip.is_unspecified:
        return "unspecified"
    if not ip.is_global:        # 100.64.0.0/10 shared address space (CGNAT, Tailscale)
        return "non-global"
    return None


class Blocked(Exception):
    pass


class PinningProxy:
    def __init__(self, vet=None, connect_timeout=10.0):
        # vet(ip, port) -> reason|None. Tests inject one; production uses reason_disallowed.
        self.vet = vet or (lambda ip, port: reason_disallowed(ip))
        self.connect_timeout = connect_timeout
        self.server = None
        self.port = None
        # The most recent refusals, for tests and debugging. Bounded: a hostile
        # page can cause any number of them.
        self.blocked: deque[tuple[str, int, str]] = deque(maxlen=100)

    async def start(self) -> int:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self.port

    async def close(self):
        if self.server:
            self.server.close()

    async def _dial(self, host: str, port: int):
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (socket.gaierror, UnicodeError) as exc:
            raise Blocked(f"cannot resolve: {exc}") from exc
        addrs = []
        for _fam, _t, _p, _c, sa in infos:
            ip = ipaddress.ip_address(sa[0].split("%", 1)[0])
            reason = self.vet(ip, port)
            if reason:                      # ANY disallowed answer rejects the name
                raise Blocked(f"{ip} is {reason}")
            addrs.append(str(ip))
        if not addrs:
            raise Blocked("no addresses")
        last = None
        for ip in addrs:                    # dial the vetted literal: no second lookup
            try:
                return await asyncio.wait_for(asyncio.open_connection(ip, port), self.connect_timeout)
            except (OSError, asyncio.TimeoutError) as exc:
                last = exc
        raise OSError(f"connect failed: {last}")

    @staticmethod
    async def _pipe(r, w):
        try:
            while True:
                d = await r.read(65536)
                if not d:
                    break
                w.write(d)
                await w.drain()
        except (OSError, asyncio.CancelledError):
            pass
        finally:
            try:
                w.close()
            except Exception:
                pass

    async def _handle(self, cr, cw):
        host, port = "?", 0
        try:
            head = await asyncio.wait_for(cr.readuntil(b"\r\n\r\n"), 15)
            if len(head) > MAX_HEAD:
                raise Blocked("request head too large")
            lines = head.split(b"\r\n")
            method, target, _ver = lines[0].split(b" ", 2)
            if method == b"CONNECT":
                h, _, p = target.decode("ascii").rpartition(":")
                host, port = h.strip("[]"), int(p)
                ur, uw = await self._dial(host, port)
                cw.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                await cw.drain()
            else:
                u = urlsplit(target.decode("ascii"))
                if u.scheme != "http" or not u.hostname:
                    raise Blocked("only absolute http:// URIs and CONNECT are proxied")
                host, port = u.hostname, u.port or 80
                ur, uw = await self._dial(host, port)
                path = (u.path or "/") + (("?" + u.query) if u.query else "")
                out = [method + b" " + path.encode("ascii") + b" HTTP/1.1"]
                out += [l for l in lines[1:] if l and l.split(b":", 1)[0].strip().lower() not in _HOP]
                out += [b"Connection: close", b"", b""]
                uw.write(b"\r\n".join(out))
                await uw.drain()
            await asyncio.gather(self._pipe(cr, uw), self._pipe(ur, cw))
        except Blocked as exc:
            self.blocked.append((host, port, str(exc)))
            logger.debug("egress refused %r port %d: %s", host[:200], port, exc)
            body = f"blocked by egress policy: {exc}\n".encode()
            try:
                cw.write(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\n\r\n" + body)
                await cw.drain()
            except OSError:
                pass
        except Exception:
            try:
                cw.write(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                await cw.drain()
            except Exception:
                pass
        finally:
            try:
                cw.close()
            except Exception:
                pass
