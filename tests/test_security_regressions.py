"""Regression tests for the 0.7.0 security review.

Everything here runs offline against servers started on loopback. Tests that
need Chromium are marked `browser` and skip if it cannot be launched.
"""
from __future__ import annotations

import asyncio
import gzip
import http.server
import ipaddress
import logging
import socket
import socketserver
import threading
import time
from unittest.mock import AsyncMock
from urllib.parse import urlsplit

import httpx
import pytest
import respx

import web_to_markdown_mcp.server as S
from web_to_markdown_mcp import _ssrf, serve_http
from web_to_markdown_mcp._egress import PinningProxy, reason_disallowed
from web_to_markdown_mcp._ssrf import SSRFError, assert_url_allowed

PAD = " This sentence pads the page so the extractor keeps it as article content." * 4
CANARY = "INTERNALCANARY-regress"


@pytest.fixture(autouse=True)
def _clean():
    _ssrf._cache.clear()
    serve_http._buckets.clear()
    yield


class _Srv(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _serve(fn):
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            fn(self)
        do_POST = do_GET
        def log_message(self, *a):
            pass
    s = _Srv(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def _send(h, body, ctype="text/html", status=200, headers=()):
    body = body.encode()
    h.send_response(status)
    h.send_header("Content-Type", ctype)
    h.send_header("Content-Length", str(len(body)))
    for k, v in headers:
        h.send_header(k, v)
    h.end_headers()
    h.wfile.write(body)


# --- guard: host forms the guard and the connector used to read differently --
@pytest.mark.parametrize("url", [
    "http://01200000001/",          # octal integer = 10.0.0.1 (was read as decimal 71.134.140.1)
    "http://012.0.0.1/" if socket.getaddrinfo("012.0.0.1", 80)[0][4][0] == "10.0.0.1" else "http://10.0.0.1/",
    "http://100.64.0.1/",           # shared address space (CGNAT / Tailscale)
    "http://[fec0::1]/",            # deprecated site-local
    "http://[64:ff9b::a00:1]/",     # NAT64 of 10.0.0.1
    "http://example.com:99999/",    # malformed -> SSRFError, not a stray ValueError
    "http://a..b/",                 # resolver raises UnicodeError
])
async def test_guard_refuses(url):
    with pytest.raises(SSRFError):
        await assert_url_allowed(url)


async def test_guard_refuses_non_ascii_host():
    with pytest.raises(SSRFError):
        await assert_url_allowed("http://\u00df.example/")


async def test_tool_vets_the_same_name_httpx_will_connect_to(monkeypatch):
    """'ß' is 'ss' to the stdlib resolver and 'xn--zca' to httpx. Only one may be used."""
    looked_up = []
    real = socket.getaddrinfo

    def fake(host, port, *a, **kw):
        wire = host.encode("idna") if isinstance(host, str) else host
        if wire.endswith(b".wtm-test.example"):
            looked_up.append(wire.decode())
            ip = "93.184.216.34" if wire.startswith(b"ss.") else "127.0.0.1"
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]
        return real(host, port, *a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    r = await S.fetch_url_as_markdown("http://\u00df.wtm-test.example/secret")
    assert r.startswith("ERROR: refused")
    assert looked_up and all(n.startswith("xn--zca.") for n in looked_up)


# --- egress proxy -----------------------------------------------------------
async def test_proxy_refuses_internal_and_pins_the_vetted_address(monkeypatch):
    internal = _serve(lambda h: _send(h, CANARY, "text/plain"))
    port = internal.server_address[1]
    proxy = PinningProxy()
    await proxy.start()
    try:
        async with httpx.AsyncClient(proxy=f"http://127.0.0.1:{proxy.port}", trust_env=False) as c:
            for target in (f"http://127.0.0.1:{port}/", f"http://localhost:{port}/", f"http://01200000001:{port}/"):
                r = await c.get(target)
                assert r.status_code == 403 and CANARY not in r.text
        # CONNECT (https, WebSocket) takes the same decision.
        rd, wr = await asyncio.open_connection("127.0.0.1", proxy.port)
        wr.write(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
        assert b" 403 " in await rd.readline()
        wr.close()

        # Rebinding: the name is resolved ONCE and the vetted literal is dialled.
        calls = []
        real = socket.getaddrinfo

        def flipping(host, p, *a, **kw):
            if host == "rebind.wtm-test.example":
                calls.append(host)
                ip = "127.0.0.1" if len(calls) == 1 else "169.254.169.254"
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, p))]
            return real(host, p, *a, **kw)

        monkeypatch.setattr(socket, "getaddrinfo", flipping)
        allow = PinningProxy(vet=lambda ip, p: None if p == port else reason_disallowed(ip))
        await allow.start()
        async with httpx.AsyncClient(proxy=f"http://127.0.0.1:{allow.port}", trust_env=False) as c:
            r = await c.get(f"http://rebind.wtm-test.example:{port}/")
        assert r.status_code == 200 and CANARY in r.text and calls == ["rebind.wtm-test.example"]
        await allow.close()
    finally:
        await proxy.close()
        internal.shutdown()


async def test_proxy_remembers_a_bounded_number_of_refusals():
    proxy = PinningProxy()
    await proxy.start()
    try:
        for _ in range(proxy.blocked.maxlen + 5):
            rd, wr = await asyncio.open_connection("127.0.0.1", proxy.port)
            wr.write(b"CONNECT 127.0.0.1:1 HTTP/1.1\r\n\r\n")
            await rd.read()
            wr.close()
        assert len(proxy.blocked) == proxy.blocked.maxlen
    finally:
        await proxy.close()


async def test_proxy_forwards_what_the_client_sent_before_the_connection_was_up():
    async def echo(r, w):
        w.write(await r.readexactly(5))
        await w.drain()
        w.close()

    srv = await asyncio.start_server(echo, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]
    proxy = PinningProxy(vet=lambda ip, p: None)
    await proxy.start()
    try:
        rd, wr = await asyncio.open_connection("127.0.0.1", proxy.port)
        wr.write(f"CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\nhello".encode())
        assert (await asyncio.wait_for(rd.read(), 5)).endswith(b"\r\n\r\nhello")
        wr.close()
    finally:
        await proxy.close()
        srv.close()


# --- slow DNS ---------------------------------------------------------------
@pytest.fixture
def slow_dns(monkeypatch):
    """Names under .slow.test never resolve while the test runs. Yields the
    names whose lookup has started."""
    started, release, real = [], threading.Event(), socket.getaddrinfo

    def fake(host, *a, **kw):
        if str(host).endswith(".slow.test"):
            started.append(host)
            release.wait(60)
            raise socket.gaierror("timed out")
        return real(host, *a, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    yield started
    release.set()


async def _connect_request(proxy, host):
    rd, wr = await asyncio.open_connection("127.0.0.1", proxy.port)
    wr.write(f"CONNECT {host}:1 HTTP/1.1\r\n\r\n".encode())
    return rd, wr


async def test_lookups_queued_by_a_client_that_left_are_dropped(slow_dns):
    proxy = PinningProxy()
    await proxy.start()
    try:
        threads = proxy._pool._max_workers
        clients = [(await _connect_request(proxy, f"h{i}.slow.test"))[1] for i in range(threads * 4)]
        while len(slow_dns) < threads:
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.2)
        assert proxy._pool._work_queue.qsize() == threads * 3
        for wr in clients:
            wr.close()
        await asyncio.sleep(0.2)
        # What is left in the queue is cancelled: it runs nothing when a thread is free.
        left = [proxy._pool._work_queue.get_nowait() for _ in range(threads * 3)]
        assert all(item.future.cancelled() for item in left)
    finally:
        await proxy.close()


async def test_slow_names_in_a_page_do_not_delay_the_httpx_tier(slow_dns, monkeypatch):
    monkeypatch.setattr(S, "_proxies", {})
    try:
        browser, http_ = await S._get_proxy("browser"), await S._get_proxy("http")
        for i in range(60):
            await _connect_request(browser, f"h{i}.slow.test")
        while not slow_dns:
            await asyncio.sleep(0.01)
        rd, wr = await _connect_request(http_, "localhost")
        assert b" 403 " in await asyncio.wait_for(rd.readline(), 5)
        wr.close()
        with pytest.raises(SSRFError, match="loopback"):         # the guard on the tool input
            await asyncio.wait_for(assert_url_allowed("http://localhost/"), 5)
    finally:
        for p in S._proxies.values():
            await p.close()


# --- several addresses ------------------------------------------------------
@pytest.mark.parametrize("first", ["never answers", "fails at once"])
async def test_an_address_that_does_not_answer_does_not_stall_the_fetch(monkeypatch, first):
    srv = _serve(lambda h: _send(h, "# Title", "text/markdown"))
    port = srv.server_address[1]
    real_lookup, real_open, dialled = socket.getaddrinfo, asyncio.open_connection, []

    def lookup(host, p, *a, **kw):
        if host != "dual.wtm-test.example":
            return real_lookup(host, p, *a, **kw)
        v6 = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", (f"2606:4700::{i}", p, 0, 0)) for i in range(1, 9)]
        return v6 + [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]

    async def open_connection(host=None, p=None, **kw):
        if p == port:
            dialled.append(host)
        if str(host).startswith("2606:"):
            if first == "fails at once":
                raise OSError("no route")
            await asyncio.sleep(3600)
        return await real_open(host, p, **kw)

    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    monkeypatch.setattr(asyncio, "open_connection", open_connection)
    monkeypatch.setattr(S, "assert_url_allowed", AsyncMock())
    proxy = PinningProxy(vet=lambda ip, p: None)
    await proxy.start()
    monkeypatch.setattr(S, "_proxies", {"http": proxy})
    try:
        t = time.monotonic()
        assert await S._try_http(f"http://dual.wtm-test.example:{port}/") == "# Title"
        assert time.monotonic() - t < 3
        assert dialled[:2] == ["2606:4700::1", "127.0.0.1"]     # families alternate
    finally:
        await proxy.close()
        srv.shutdown()


async def test_one_disallowed_address_stops_every_connection(monkeypatch):
    def lookup(host, p, *a, **kw):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, p)) for ip in ("93.184.216.34", "10.0.0.1")]

    proxy = PinningProxy()
    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    monkeypatch.setattr(proxy, "_connect", AsyncMock())
    with pytest.raises(Exception, match="10.0.0.1 is private"):
        await proxy._dial("mixed.wtm-test.example", 80)
    proxy._connect.assert_not_called()
    await proxy.close()


# --- limits -----------------------------------------------------------------
@pytest.mark.parametrize("declared,body,expected", [
    ("punycode", b"a" * 200_000 + b"-" + b"a" * 200_000, None),   # froze the server for 3 s; 5 MiB, for minutes
    ("Punycode", b"abc-def", "abc-def"),
    ("idna", b"xn--zca", "xn--zca"),
    ("unicode_escape", rb"\x41", r"\x41"),
    ("no-such-charset", "\u00e9".encode(), "\u00e9"),
    ("windows-1252", b"\x93hi\x94", "\u201chi\u201d"),
    ("Shift_JIS", "\u65e5\u672c".encode("shift_jis"), "\u65e5\u672c"),
    ("gb18030", "\u4e2d\u6587".encode("gb18030"), "\u4e2d\u6587"),
])
async def test_only_document_encodings_are_decoded(monkeypatch, declared, body, expected):
    monkeypatch.setattr(S, "assert_url_allowed", AsyncMock())
    with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(
            200, content=body, headers={"content-type": f"text/markdown; charset={declared}"}))
        async with httpx.AsyncClient() as c:
            t = time.monotonic()
            _, text = await S._guarded_get(c, "https://example.com/")
    assert text == (body.decode() if expected is None else expected)
    assert time.monotonic() - t < 1


@pytest.mark.parametrize("encoding,accepted", [
    ("gzip", True), ("gzip, gzip", False), ("br", False), ("zstd", False)])
async def test_httpx_tier_decodes_one_layer_of_gzip_only(monkeypatch, encoding, accepted):
    """2 KiB of 'gzip, gzip' inflated to 3 GiB of memory before the size check ran."""
    body = gzip.compress(b"# Title")
    if encoding == "gzip, gzip":
        body = gzip.compress(body)

    def reply(h):
        h.send_response(200)
        h.send_header("Content-Type", "text/markdown")
        h.send_header("Content-Encoding", encoding)
        h.send_header("Content-Length", str(len(body)))
        h.end_headers()
        h.wfile.write(body)

    srv = _serve(reply)
    monkeypatch.setattr(S, "assert_url_allowed", AsyncMock())
    try:
        async with httpx.AsyncClient(trust_env=False) as c:
            url = f"http://127.0.0.1:{srv.server_address[1]}/"
            if accepted:
                assert (await S._guarded_get(c, url))[1] == "# Title"
            else:
                with pytest.raises(S._Undecodable):
                    await S._guarded_get(c, url)
    finally:
        srv.shutdown()


async def test_long_real_world_page_is_not_refused():
    """The longest page measured was 4.1 MiB; an earlier 2 MiB cap refused it."""
    row = "<p>" + "An ordinary sentence in a very long article. " * 20 + "</p>"
    html = "<html><body><article><h1>Long</h1>" + row * (int(4.2 * 1024 * 1024) // len(row)) + "</article></body></html>"
    assert len(html) > 4.1 * 1024 * 1024
    assert "ordinary sentence" in await S._extract(html, "https://example.com/")


async def test_oversized_document_is_refused_inside_the_browser():
    page = AsyncMock()
    page.evaluate.return_value = None        # what the script returns when over the limit
    with pytest.raises(S._TooLarge):
        await S._page_html(page)
    assert page.evaluate.call_args.args[1] == S._MAX_BODY_BYTES
    page.content.assert_not_called()         # that would copy the whole document here


async def test_extraction_does_not_use_the_dns_thread_pool(monkeypatch):
    import trafilatura
    monkeypatch.setattr(trafilatura, "extract", lambda *a, **k: threading.current_thread().name)
    assert (await S._extract("<html></html>", "https://example.com/")).startswith("wtm-extract")


async def test_httpx_tier_caps_decoded_body():
    with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(
            200, text="A" * (S._MAX_BODY_BYTES + 1), headers={"content-type": "text/markdown"}))
        r = await S.fetch_url_as_markdown("https://example.com/")
    assert r.startswith("ERROR: refused") and "larger than" in r


async def test_extraction_does_not_block_the_event_loop(monkeypatch):
    import trafilatura
    monkeypatch.setattr(trafilatura, "extract", lambda *a, **k: time.sleep(0.6) or "x")
    worst, stop = [0.0], False

    async def beat():
        last = time.monotonic()
        while not stop:
            await asyncio.sleep(0.02)
            now = time.monotonic(); worst[0] = max(worst[0], now - last); last = now

    t = asyncio.create_task(beat())
    assert await S._extract("<html></html>", "https://example.com/") == "x"
    stop = True
    await t
    assert worst[0] < 0.3


async def test_caller_cannot_raise_the_time_budgets(monkeypatch):
    seen = {}

    async def fake(url, wait_until, timeout_ms, headless, budget, interval):
        seen.update(timeout_ms=timeout_ms, budget=budget, interval=interval)
        return "ok"

    async def none(url):
        return None

    monkeypatch.setattr(S, "_browser_fetch", fake)
    monkeypatch.setattr(S, "_try_http", none)
    await S.fetch_url_as_markdown("https://example.com/", timeout_ms=0, poll_budget_ms=10**9, poll_interval_ms=-5)
    assert 1 <= seen["timeout_ms"] <= S._MAX_TIMEOUT_MS
    assert seen["budget"] <= S._MAX_POLL_BUDGET_MS and seen["interval"] >= S._MIN_POLL_INTERVAL_MS


@pytest.mark.parametrize("log", [
    "Chromium sandboxing failed!", "Running as root without --no-sandbox is not supported."])
async def test_sandbox_failure_names_the_setting(monkeypatch, log):
    monkeypatch.setattr(S, "_try_http", AsyncMock(return_value=None))
    monkeypatch.setattr(S, "assert_url_allowed", AsyncMock())
    monkeypatch.setattr(S, "_browser_fetch", AsyncMock(side_effect=RuntimeError("Browser logs:\n" + log)))
    r = await S.fetch_url_as_markdown("https://example.com/")
    assert r.startswith("ERROR") and "WTM_CHROMIUM_SANDBOX" in r and "Browser logs" not in r


# --- HTTP gate --------------------------------------------------------------
@pytest.fixture
def one_key(monkeypatch):
    monkeypatch.setattr(serve_http, "_load_keys", lambda: frozenset({"k" * 40}))


async def _call_gate(scope_extra):
    sent, inner = [], []

    async def app(scope, receive, send):
        inner.append(scope["type"])

    async def send(msg):
        sent.append(msg)

    scope = {"type": "http", "path": "/mcp", "query_string": b"", "headers": [], "client": ("203.0.113.9", 1)}
    scope.update(scope_extra)
    await serve_http.Gate(app)(scope, None, send)
    return sent, inner


async def test_gate_survives_hostile_bytes(one_key):
    sent, inner = await _call_gate({"query_string": b"key=%ff"})
    assert sent[0]["status"] == 401 and not inner
    sent, inner = await _call_gate({"headers": [(b"x-junk", b"\xff"), (b"cf-connecting-ip", b"\xfe")]})
    assert sent[0]["status"] == 401 and not inner
    sent, inner = await _call_gate({"query_string": b"key=" + b"k" * 40})
    assert inner == ["http"]


async def test_gate_does_not_forward_websocket_scopes(one_key):
    sent, inner = await _call_gate({"type": "websocket", "query_string": b"key=" + b"k" * 40})
    assert not inner and sent and sent[0]["type"] == "websocket.close"
    _, inner = await _call_gate({"type": "lifespan"})
    assert inner == ["lifespan"]


def test_rate_limit_identity_and_bound():
    hdr = [(b"cf-connecting-ip", b"198.51.100.7"), (b"x-forwarded-for", b"198.51.100.8")]
    assert serve_http._client_ip({"client": ("203.0.113.9", 1), "headers": hdr}) == "203.0.113.9"   # untrusted peer
    assert serve_http._client_ip({"client": ("127.0.0.1", 1), "headers": hdr}) == "198.51.100.7"    # the tunnel
    a = serve_http._client_ip({"client": ("2001:db8:1:2::1", 1), "headers": []})
    b = serve_http._client_ip({"client": ("2001:db8:1:2:ffff::9", 1), "headers": []})
    assert a == b                                                                                    # one /64, one bucket
    for i in range(20000):
        serve_http._rate_ok(f"id{i}")
    assert len(serve_http._buckets) <= serve_http._MAX_BUCKETS


def test_scrub_filter_redacts_any_query_string():
    f = serve_http._ScrubKeyFilter()
    rec = logging.LogRecord("uvicorn.error", logging.INFO, "", 0, '%s - "WebSocket %s" 403',
                            ("1.2.3.4:5", "/mcp?%6Bey=SECRETSECRET"), None)
    f.filter(rec)
    assert "SECRETSECRET" not in rec.getMessage()


async def test_host_allowlist_is_enforced(one_key):
    app = serve_http._build_app()
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as c:
        r = await c.post("/mcp?key=" + "k" * 40, json={}, headers={"host": "evil.example"})
    assert r.status_code == 421


@pytest.mark.parametrize("origin,allowed", [
    (None, True),
    ("https://fetch.example", True),         # TLS ends at the tunnel; this was refused
    ("http://fetch.example", True),
    ("https://evil.example", False),
    ("https://fetch.example.evil.example", False),
    ("https://fetch.example:8443", False),
    ("null", False),
])
async def test_origin_of_the_tunnel_hostname_is_accepted(one_key, monkeypatch, origin, allowed):
    monkeypatch.setattr(serve_http, "ALLOWED_HOSTS", ["127.0.0.1", "localhost", "fetch.example"])
    app = serve_http._build_app()
    headers = {"host": "fetch.example"} | ({"origin": origin} if origin else {})
    async with app.app.lifespan(app.app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1") as c:
            r = await c.post("/mcp?key=" + "k" * 40, json={}, headers=headers)
    assert (r.status_code != 403) == allowed and r.status_code != 421


# --- browser tier (needs Chromium) ------------------------------------------
@pytest.fixture
async def arena():
    """attacker server A (counts as public), internal server B, UDP listener U."""
    hits, udp = [], []

    def internal(h):
        n = int(h.headers.get("Content-Length") or 0)
        hits.append((h.command, h.path, h.rfile.read(n) if n else b""))
        _send(h, f"<html><body><article><h1>Internal</h1><p>{CANARY}.{PAD}</p></article></body></html>")

    b = _serve(internal)
    B = b.server_address[1]
    us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    us.bind(("127.0.0.1", 0))
    us.settimeout(0.2)
    U = us.getsockname()[1]
    payloads = {}

    def attacker(h):
        u = urlsplit(h.path)
        if "Mozilla" not in h.headers.get("User-Agent", ""):
            return _send(h, "<html><body><p>Please enable javascript</p></body></html>")
        if u.path == "/r":
            code, to = u.query.split("&", 1)
            h.send_response(int(code)); h.send_header("Location", to); h.send_header("Content-Length", "0"); h.end_headers()
            return
        tick = "<script>let n=0;const t=setInterval(()=>{tick.textContent=++n;if(n>20)clearInterval(t)},100)</script>"
        _send(h, f"<html><body><article><h1>A</h1><p>public.{PAD}</p><p id=tick>0</p></article>{payloads.get(u.path, '')}{tick}</body></html>")

    a = _serve(attacker)
    A = a.server_address[1]
    real = S.assert_url_allowed

    async def guard(url, pool=None):
        if urlsplit(url).port != A:
            await real(url, pool)

    S.assert_url_allowed = guard
    old_proxies = S._proxies
    proxy = PinningProxy(vet=lambda ip, port: None if port == A else reason_disallowed(ip))
    await proxy.start()
    S._proxies = {"http": proxy, "browser": proxy}
    old_browser, S._headless_browser = S._headless_browser, None   # relaunch with this proxy
    try:
        yield dict(A=A, B=B, U=U, hits=hits, payloads=payloads, us=us, udp=udp)
    finally:
        S.assert_url_allowed = real
        if S._headless_browser is not None:
            await S._headless_browser.close()
        S._headless_browser, S._proxies = old_browser, old_proxies
        await proxy.close()
        a.shutdown(); b.shutdown(); us.close()


async def _fetch(url):
    r = await S.fetch_url_as_markdown(url, timeout_ms=15000, poll_budget_ms=3500)
    if "Executable doesn't exist" in r:
        pytest.skip("Chromium not installed")
    # Every attack looks "blocked" if the browser never started.
    assert S._headless_browser is not None and S._headless_browser.is_connected(), r
    return r


@pytest.mark.browser
@pytest.mark.parametrize("name", ["redirect_302", "form_post_307", "popup", "websocket", "fetch_redirect", "prefetch", "webrtc"])
async def test_browser_cannot_reach_internal_address(arena, name):
    A, B, U = arena["A"], arena["B"], arena["U"]
    b = f"http://127.0.0.1:{B}/hit"
    url = f"http://127.0.0.1:{A}/p"
    arena["payloads"]["/p"] = {
        "redirect_302": "",
        "form_post_307": f"<form id=f method=post action='/r?307&{b}'><input name=cmd value=W></form><script>f.submit()</script>",
        "popup": f"<script>window.open('{b}')</script>",
        "websocket": f"<script>new WebSocket('ws://127.0.0.1:{B}/hit')</script>",
        "fetch_redirect": f"<script>fetch('/r?302&{b}',{{mode:'no-cors'}}).catch(()=>{{}})</script>",
        "prefetch": '<script type="speculationrules">{"prefetch":[{"source":"list","urls":["%s"],"eagerness":"immediate"}]}</script>' % b,
        "webrtc": "<script>const pc=new RTCPeerConnection({iceServers:[{urls:'stun:127.0.0.1:%d'}]});pc.createDataChannel('x');pc.createOffer().then(o=>pc.setLocalDescription(o))</script>" % U,
    }[name]
    if name == "redirect_302":
        url = f"http://127.0.0.1:{A}/r?302&{b}"
    r = await _fetch(url)
    await asyncio.sleep(0.3)
    try:
        arena["us"].recvfrom(64)
        got_udp = True
    except OSError:
        got_udp = False
    assert CANARY not in r
    assert arena["hits"] == [] and not got_udp


@pytest.mark.browser
async def test_browser_tier_refuses_an_oversized_page(arena, monkeypatch):
    monkeypatch.setattr(S, "_MAX_BODY_BYTES", 200_000)
    arena["payloads"]["/p"] = "<div hidden id=d></div><script>d.textContent='A'.repeat(300000)</script>"
    r = await _fetch(f"http://127.0.0.1:{arena['A']}/p")
    assert r.startswith("ERROR") and "larger than" in r


@pytest.mark.browser
async def test_unresponsive_page_releases_the_browser_slot(arena, monkeypatch):
    monkeypatch.setattr(S, "_MAX_POLL_BUDGET_MS", 1000)
    arena["payloads"]["/p"] = "<script>setInterval(()=>tick.textContent=performance.now(),30);setTimeout(()=>{for(;;){}},700)</script>"
    r = await asyncio.wait_for(
        S.fetch_url_as_markdown(f"http://127.0.0.1:{arena['A']}/p", timeout_ms=3000, poll_budget_ms=1000), 30)
    assert r.startswith("ERROR")
    arena["payloads"]["/p"] = ""
    assert "public" in await _fetch(f"http://127.0.0.1:{arena['A']}/p")


@pytest.mark.browser
async def test_slow_names_in_one_page_do_not_delay_the_next(arena, slow_dns):
    A = arena["A"]
    # Images go through the URL guard; WebSockets reach the egress proxy directly.
    arena["payloads"]["/slow"] = (
        "<script>for(let i=0;i<200;i++){new Image().src=`http://i${i}.slow.test/`}"
        "for(let i=0;i<200;i++){try{new WebSocket(`ws://w${i}.slow.test/`)}catch(e){}}</script>")
    arena["payloads"]["/next"] = "<img src='http://localhost:1/x'>"
    assert "public" in await _fetch(f"http://127.0.0.1:{A}/slow")
    assert any(n.startswith("i") for n in slow_dns) and any(n.startswith("w") for n in slow_dns)
    await asyncio.sleep(0.5)
    started = len(slow_dns)
    t = time.monotonic()
    assert "public" in await _fetch(f"http://127.0.0.1:{A}/next")
    assert time.monotonic() - t < 10
    assert len(slow_dns) == started          # nothing from the first page is still being looked up
