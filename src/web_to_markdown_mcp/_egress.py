"""Egress proxy for web-to-markdown-mcp.

A loopback-only forward proxy that is the single place where an outbound
connection is authorised. For every request (absolute-URI HTTP or CONNECT) it

  1. resolves the host itself, once;
  2. classifies every resolved address (never the host *string*);
  3. connects to the vetted address literally, so nothing re-resolves.

httpx and Chromium are both pointed at one of these (one each, so that lookups
a page causes cannot delay the other tier). Because the check is on the socket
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
from concurrent.futures import ThreadPoolExecutor
from functools import partial
from itertools import zip_longest
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

_SITE_LOCAL = ipaddress.ip_network("fec0::/10")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_HOP = {b"proxy-connection", b"proxy-authorization", b"connection", b"keep-alive"}
MAX_HEAD = 64 * 1024
_NEXT_ADDRESS_DELAY = 0.25     # head start for each address before the next is tried (RFC 8305)

# A lookup occupies a thread until the resolver answers or gives up, and nothing
# can interrupt it. Lookups that a page in the browser can cause therefore never
# share threads with anyone else's: each proxy has its own pool, and the browser's
# proxy and the URL guard get new ones for each page (server.py). This pool is for
# the guard's other lookups, on the caller's URL and on httpx redirects, which a
# fetch makes one at a time.
_lookup_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="wtm-dns")


def new_lookup_pool() -> ThreadPoolExecutor:
    return ThreadPoolExecutor(max_workers=16, thread_name_prefix="wtm-dns-page")


async def resolve(host: str, port: int, pool: ThreadPoolExecutor | None = None) -> list:
    """Every address host resolves to, as ipaddress objects, in resolver order.
    Raises what socket.getaddrinfo raises. Cancelling it drops a queued lookup."""
    infos = await asyncio.get_running_loop().run_in_executor(
        pool or _lookup_pool, partial(socket.getaddrinfo, host, port, type=socket.SOCK_STREAM))
    return [ipaddress.ip_address(info[4][0].split("%", 1)[0]) for info in infos]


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


def _close_unused(task) -> None:
    """Done-callback for a connection attempt whose result nobody will use."""
    if not task.cancelled() and task.exception() is None:
        task.result()[1].close()


class PinningProxy:
    def __init__(self, vet=None, connect_timeout=10.0):
        # vet(ip, port) -> reason|None. Tests inject one; production uses reason_disallowed.
        self.vet = vet or (lambda ip, port: reason_disallowed(ip))
        self.connect_timeout = connect_timeout
        self.server = None
        self.port = None
        self._pool = new_lookup_pool()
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
        self._pool.shutdown(wait=False, cancel_futures=True)

    def renew_lookup_threads(self) -> None:
        """Leave the lookups now running to finish on their own threads and use new
        ones from here on. Called after each browser fetch: a page's slow names
        would otherwise hold every thread until the resolver gives up on them.
        Nothing is cancelled, because another page may still be waiting."""
        old, self._pool = self._pool, new_lookup_pool()
        old.shutdown(wait=False)

    async def _dial(self, host: str, port: int):
        try:
            ips = await resolve(host, port, self._pool)
        except (socket.gaierror, UnicodeError) as exc:
            raise Blocked(f"cannot resolve: {exc}") from exc
        for ip in ips:
            reason = self.vet(ip, port)
            if reason:                      # ANY disallowed answer rejects the name
                raise Blocked(f"{ip} is {reason}")
        if not ips:
            raise Blocked("no addresses")
        return await self._connect(ips, port)

    async def _connect(self, ips: list, port: int):
        """Connect to the first of the vetted addresses that answers. The next one
        is tried when an attempt fails or after a short delay, alternating IPv6
        and IPv4, so an address that never answers costs a fraction of a second."""
        same = [ip for ip in ips if ip.version == ips[0].version]
        other = [ip for ip in ips if ip.version != ips[0].version]
        order = [ip for pair in zip_longest(same, other) for ip in pair if ip is not None]
        tasks, pending, winner, last = [], set(), None, None
        try:
            while order or pending:
                if order:                   # dial the vetted literal: no second lookup
                    task = asyncio.create_task(asyncio.wait_for(
                        asyncio.open_connection(str(order.pop(0)), port), self.connect_timeout))
                    tasks.append(task)
                    pending.add(task)
                done, pending = await asyncio.wait(
                    pending, timeout=_NEXT_ADDRESS_DELAY if order else None,
                    return_when=asyncio.FIRST_COMPLETED)
                for task in done:
                    if task.exception() is None:
                        winner = task
                        return task.result()
                    last = task.exception()
            raise OSError(f"connect failed: {last!r}")
        finally:
            for task in tasks:
                if task is not winner:
                    task.cancel()
                    task.add_done_callback(_close_unused)

    async def _dial_for(self, cr, host: str, port: int):
        """_dial, abandoned if the client disconnects first. Without this a page's
        queued lookups would outlive the page and delay the next one. Returns the
        connection and whatever the client sent in the meantime."""
        dial = asyncio.create_task(self._dial(host, port))
        early, peek = bytearray(), None
        try:
            while not dial.done() and len(early) < MAX_HEAD:
                peek = asyncio.create_task(cr.read(65536))
                await asyncio.wait({dial, peek}, return_when=asyncio.FIRST_COMPLETED)
                if not peek.done():
                    peek.cancel()           # loses nothing: unread data stays in cr
                    await asyncio.wait({peek})
                if not peek.cancelled():
                    data = peek.result()
                    if not data:
                        raise ConnectionResetError("client disconnected")
                    early += data
            ur, uw = await dial
            return ur, uw, bytes(early)
        except BaseException:
            if peek is not None:
                peek.cancel()
            dial.cancel()
            dial.add_done_callback(_close_unused)
            raise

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
        host, port, uw = "?", 0, None
        try:
            head = await asyncio.wait_for(cr.readuntil(b"\r\n\r\n"), 15)
            if len(head) > MAX_HEAD:
                raise Blocked("request head too large")
            lines = head.split(b"\r\n")
            method, target, _ver = lines[0].split(b" ", 2)
            if method == b"CONNECT":
                h, _, p = target.decode("ascii").rpartition(":")
                host, port = h.strip("[]"), int(p)
                ur, uw, early = await self._dial_for(cr, host, port)
                cw.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                await cw.drain()
            else:
                u = urlsplit(target.decode("ascii"))
                if u.scheme != "http" or not u.hostname:
                    raise Blocked("only absolute http:// URIs and CONNECT are proxied")
                host, port = u.hostname, u.port or 80
                ur, uw, early = await self._dial_for(cr, host, port)
                path = (u.path or "/") + (("?" + u.query) if u.query else "")
                out = [method + b" " + path.encode("ascii") + b" HTTP/1.1"]
                out += [l for l in lines[1:] if l and l.split(b":", 1)[0].strip().lower() not in _HOP]
                out += [b"Connection: close", b"", b""]
                uw.write(b"\r\n".join(out))
            uw.write(early)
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
            for w in (cw, uw):
                try:
                    if w is not None:
                        w.close()
                except Exception:
                    pass
