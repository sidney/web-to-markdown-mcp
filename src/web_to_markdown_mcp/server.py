"""web-to-markdown-mcp server.

Fetches URLs and returns the main content as clean Markdown. Uses a
three-tier strategy: (1) Accept: text/markdown fast-path for servers that
natively serve markdown; (2) plain HTTP + trafilatura for pages with
static HTML content; (3) persistent headless Chromium for JS-heavy or
bot-protected pages where tiers 1 and 2 yield nothing.
"""
from __future__ import annotations

import asyncio
import codecs
import logging
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from typing import Literal
from urllib.parse import urlsplit

import httpx
import trafilatura
from fastmcp import FastMCP
from patchright.async_api import (
    Browser,
    Page,
    TimeoutError as PlaywrightTimeoutError,
    async_playwright,
)

# Relative import: _ssrf.py must live in this package, next to server.py.
# Running server.py as a loose script (rather than via the installed package)
# breaks this import; use the package entrypoints (main / serve_http:main).
# See docs/security.md, "Packaging & entrypoints".
from ._egress import PinningProxy, new_lookup_pool
from ._ssrf import SSRFError, assert_url_allowed

logger = logging.getLogger(__name__)

WaitUntil = Literal["load", "domcontentloaded", "networkidle", "commit"]

_ACCEPT_HEADER = "text/markdown, text/html;q=0.9, */*;q=0.8"
_FAST_PATH_TIMEOUT = 10.0
_MAX_REDIRECTS = 5
# Tier-2 heuristic: if trafilatura yields fewer than this many characters from
# an HTML response larger than _MIN_RAW_BYTES, the page is likely a JS shell
# whose real content requires a browser to render.
_MIN_EXTRACTED_CHARS = 200
_MIN_RAW_BYTES = 5000
# An HTML page sent as text/plain. Only a whole page counts: Markdown files often
# start with some other tag, such as a centred logo.
_HTML_PAGE = re.compile(r"[\s\ufeff]*<(?:!doctype\s+html|html)[\s>]", re.IGNORECASE)

# Hard limits. None of these may be raised by a tool argument.
# The page-size cap applies after decompression, and to the rendered DOM. The
# largest real page measured while choosing it was 4.1 MiB (a long Wikipedia
# table); extraction time grows faster than page size, so do not raise it far.
_MAX_BODY_BYTES = int(os.environ.get("WTM_MAX_BODY_BYTES", str(5 * 1024 * 1024)))
# A decoder inflates a whole network chunk (64 KiB) before the size check can
# run. One layer of gzip/deflate bounds that to about 64 MiB. Stacked encodings
# ("gzip, gzip") multiply it and brotli/zstd have no such bound, so those are
# never decoded here; the browser tier can still try the page.
_DECODABLE = {"", "identity", "gzip", "deflate"}
# Encodings a page may declare: the ones browsers support. Others are read as
# UTF-8. Python also has codecs that are not for documents, and one of them,
# punycode, takes time quadratic in the input: a 5 MiB page declaring it froze
# the event loop for over 4 minutes. A codec runs in C and holds the GIL, so no
# deadline or thread helps. The slowest of these takes 0.3 s on hostile input.
_CHARSETS = {codecs.lookup(name).name for name in (
    "ascii utf-8 utf-8-sig utf-16 utf-16-le utf-16-be "
    "iso-8859-1 iso-8859-2 iso-8859-3 iso-8859-4 iso-8859-5 iso-8859-6 iso-8859-7 iso-8859-8 "
    "iso-8859-9 iso-8859-10 iso-8859-11 iso-8859-13 iso-8859-14 iso-8859-15 iso-8859-16 "
    "cp1250 cp1251 cp1252 cp1253 cp1254 cp1255 cp1256 cp1257 cp1258 cp874 tis-620 cp866 "
    "koi8-r koi8-u mac-roman mac-cyrillic "
    "gb2312 gbk gb18030 big5 cp950 big5hkscs euc-jp iso-2022-jp shift_jis cp932 euc-kr cp949").split()}
_HTTP_DEADLINE = 20.0          # whole httpx tier, all hops (httpx timeouts are per read)
_EXTRACT_TIMEOUT = 20.0        # one trafilatura run
_MAX_TIMEOUT_MS = 120_000
_MAX_POLL_BUDGET_MS = 30_000
_MIN_POLL_INTERVAL_MS = 50
_SLOT_WAIT = 30.0              # how long a call may queue for the browser slot
_CHROMIUM_SANDBOX = os.environ.get("WTM_CHROMIUM_SANDBOX", "1") != "0"

# Serialize the browser tier. One headless page at a time bounds RAM and CPU
# on the shared 2-vCPU box; tiers 1-2 (plain httpx) stay concurrent. Tunable
# via env, but 1 is the intended default.
_BROWSER_CONCURRENCY = int(os.environ.get("WTM_BROWSER_CONCURRENCY", "1"))
_fetch_semaphore = asyncio.Semaphore(_BROWSER_CONCURRENCY)

# Extraction gets its own threads, so a few slow pages cannot hold up anything
# else that uses the default pool. DNS lookups have theirs in _egress.py.
_extract_pool = ThreadPoolExecutor(max_workers=4, thread_name_prefix="wtm-extract")

_playwright_instance = None
_headless_browser: Browser | None = None
_browser_lock = asyncio.Lock()
_proxies: dict[str, PinningProxy] = {}
_proxy_lock = asyncio.Lock()


async def _get_proxy(tier: Literal["http", "browser"]) -> PinningProxy:
    """The one egress point for httpx or for Chromium (see _egress.py). They get
    one each so that a page's slow DNS names cannot hold up the httpx tier."""
    async with _proxy_lock:
        if tier not in _proxies:
            p = PinningProxy()
            await p.start()
            _proxies[tier] = p
    return _proxies[tier]


def _launch_options(proxy: PinningProxy, headless: bool) -> dict:
    return dict(
        headless=headless,
        chromium_sandbox=_CHROMIUM_SANDBOX,
        # "<-loopback>" removes Chromium's implicit proxy bypass for localhost.
        proxy={"server": f"http://127.0.0.1:{proxy.port}", "bypass": "<-loopback>"},
        # WebRTC may only use transports that go through the proxy (no direct UDP).
        args=["--force-webrtc-ip-handling-policy=disable_non_proxied_udp"],
    )


async def _get_headless_browser() -> Browser:
    """Return the shared headless browser, launching it if needed or if it has crashed."""
    global _playwright_instance, _headless_browser
    async with _browser_lock:
        if _headless_browser is None or not _headless_browser.is_connected():
            if _playwright_instance is not None:
                try:
                    await _playwright_instance.stop()
                except Exception:
                    pass
            _playwright_instance = await async_playwright().start()
            _headless_browser = await _playwright_instance.chromium.launch(
                **_launch_options(await _get_proxy("browser"), True))
    return _headless_browser


async def _guard_route(route, pool=None) -> None:
    """Abort any browser request whose target is a disallowed address.

    Defence in depth only: the egress proxy (_egress.py) is the control.
    Chromium never offers redirect hops, WebSockets, prefetches or WebRTC to a
    route handler, so this must not be relied on alone. Only http(s) requests
    are vetted; data:, blob:, and about: are in-memory and pass through, so
    inline images and blank frames still render. Any failure aborts.

    Cost/tuning: "**/*" routes every subresource through Python, adding overhead
    on a heavy tier-3 page (the DNS part is mitigated by the guard's decision
    cache). See docs/security.md, "Operational notes".
    """
    try:
        url = route.request.url
        if urlsplit(url).scheme.lower() in ("http", "https"):
            await assert_url_allowed(url, pool)
    except (Exception, asyncio.CancelledError):    # cancelled: _drive has closed the pool
        try:
            await route.abort()
        except Exception:
            pass
        return
    await route.continue_()


@asynccontextmanager
async def _lifespan(server: FastMCP):
    yield
    global _playwright_instance, _headless_browser
    if _headless_browser is not None:
        try:
            await _headless_browser.close()
        except Exception:
            pass
    if _playwright_instance is not None:
        try:
            await _playwright_instance.stop()
        except Exception:
            pass
    while _proxies:
        await _proxies.popitem()[1].close()


mcp = FastMCP("web-to-markdown", lifespan=_lifespan)


@mcp.tool()
async def fetch_url_as_markdown(
    url: str,
    wait_until: WaitUntil = "domcontentloaded",
    timeout_ms: int = 60000,
    headless: bool = True,
    poll_budget_ms: int = 5000,
    poll_interval_ms: int = 250,
) -> str:
    """Fetch a URL and return the main content as Markdown.

    First tries a plain HTTP request with an Accept: text/markdown header.
    If the server responds with Content-Type: text/markdown (e.g. Cloudflare
    Markdown for Agents sites) or text/plain, the body is returned as it is,
    without launching a browser.

    Otherwise, uses patchright (a Playwright fork with anti-detection
    patches) to drive real Chromium, which clears most Cloudflare bot
    challenges and renders JavaScript-required pages. A single headless
    Chromium instance is kept alive across calls so subsequent fetches
    avoid the browser cold-start cost (~2-5s). After navigation, polls
    the page DOM and runs trafilatura, returning as soon as the extracted
    Markdown stabilizes across two consecutive polls — typically within a
    few hundred milliseconds of the DOM being built, regardless of whether
    trackers, ads, and analytics are still loading in the background.

    Args:
        url: The URL to fetch.
        wait_until: When the navigation step is considered complete.
            "domcontentloaded" (default) returns when the HTML is parsed
            and the DOM is built. "load" waits for all subresources
            (images, scripts, stylesheets) — slower and rarely needed
            since content-stabilization polling runs after this.
            "networkidle" waits for network to quiet — best for SPAs but
            sometimes hangs on pages with persistent connections.
            "commit" returns as soon as the response starts.
        timeout_ms: Navigation timeout in milliseconds. Default 60000.
            This is the budget for the navigation step only; content
            extraction has its own separate budget (poll_budget_ms).
        headless: Whether to run Chromium headless. Default True. Set to
            False to use a visible browser window — slower and pops a
            Chromium window on screen, but clears bot-detection challenges
            (Cloudflare, etc.) that block headless mode. If a fetch returns
            "ERROR: navigation timed out" or "ERROR: no extractable content"
            on a site that likely has bot protection, retry with
            headless=False. Requires a display, so headless=False fails on
            servers without a graphical environment unless a virtual
            display like Xvfb is configured.
        poll_budget_ms: Maximum time after navigation to wait for content
            extraction to stabilize. Default 5000. Increase for slow SPAs
            that progressively render content over many seconds, or when
            using headless=False on bot-protected sites where the
            challenge takes time to resolve — 10000-15000 is reasonable
            for the latter.
        poll_interval_ms: How often to re-attempt extraction during
            polling. Default 250.

    Returns:
        The page's main content as Markdown, or a string starting with
        "ERROR:" if the fetch or extraction fails in an expected way
        (timeout, no extractable content, refused target, etc.).
    """
    # Clamp caller-supplied budgets: they bound how long one call can hold the
    # single browser slot.
    timeout_ms = min(max(int(timeout_ms), 1), _MAX_TIMEOUT_MS)
    poll_budget_ms = min(max(int(poll_budget_ms), 0), _MAX_POLL_BUDGET_MS)
    poll_interval_ms = min(max(int(poll_interval_ms), _MIN_POLL_INTERVAL_MS), 5000)

    # One canonical ASCII form of the URL for the guard, httpx and Chromium, so
    # they cannot disagree about which host it names.
    try:
        url = str(httpx.URL(url))
    except Exception as exc:
        return f"ERROR: refused to fetch {url!r}: {exc}"

    # Gate on the target before any network activity. Redirect hops and
    # browser subresources are re-checked deeper in each tier.
    try:
        await assert_url_allowed(url)
    except SSRFError as exc:
        return f"ERROR: refused to fetch {url}: {exc}"

    try:
        md = await _try_http(url)
    except SSRFError as exc:
        return f"ERROR: refused to fetch {url}: {exc}"
    except _TooLarge as exc:
        return f"ERROR: refused to fetch {url}: {exc}"
    if md is not None:
        return md

    try:
        md = await _browser_fetch(
            url, wait_until, timeout_ms, headless, poll_budget_ms, poll_interval_ms
        )
    except PlaywrightTimeoutError:
        return f"ERROR: navigation to {url} timed out after {timeout_ms}ms"
    except asyncio.TimeoutError:
        return f"ERROR: fetching {url} exceeded its time budget"
    except Exception as exc:
        # Chromium's own messages, for a restricted host and for root. Playwright's
        # advice names an option that users of this server cannot set.
        if "sandboxing failed" in str(exc) or "without --no-sandbox" in str(exc):
            return (f"ERROR: failed to fetch {url}: Chromium's sandbox cannot start on this "
                    "system. See WTM_CHROMIUM_SANDBOX in this server's README.")
        return f"ERROR: failed to fetch {url}: {exc}"

    if not md:
        return f"ERROR: no extractable content found at {url}"
    return md


async def _browser_fetch(
    url: str,
    wait_until: WaitUntil,
    timeout_ms: int,
    headless: bool,
    poll_budget_ms: int,
    poll_interval_ms: int,
) -> str | None:
    # Semaphore bounds concurrent browser fetches (default 1). A caller queues
    # for a bounded time, and the whole page lifecycle runs under one deadline,
    # so a page that stops responding cannot hold the slot: the deadline
    # cancels the work and the finally-clause closes the context.
    deadline = (timeout_ms + poll_budget_ms) / 1000.0 + 10.0
    await asyncio.wait_for(_fetch_semaphore.acquire(), _SLOT_WAIT)
    try:
        if headless:
            browser = await _get_headless_browser()
            context = await browser.new_context(accept_downloads=False, service_workers="block")
            try:
                return await asyncio.wait_for(
                    _drive(context, url, wait_until, timeout_ms, poll_budget_ms, poll_interval_ms),
                    deadline)
            finally:
                await context.close()
        else:
            async with async_playwright() as p:
                browser = await p.chromium.launch(**_launch_options(await _get_proxy("browser"), False))
                try:
                    context = await browser.new_context(accept_downloads=False, service_workers="block")
                    return await asyncio.wait_for(
                        _drive(context, url, wait_until, timeout_ms, poll_budget_ms, poll_interval_ms),
                        deadline)
                finally:
                    await browser.close()
    finally:
        if "browser" in _proxies:
            _proxies["browser"].renew_lookup_threads()
        _fetch_semaphore.release()


async def _drive(context, url, wait_until, timeout_ms, poll_budget_ms, poll_interval_ms) -> str | None:
    # This page's lookups get their own threads. Closing the pool drops the ones
    # still queued, so names that never resolve cannot delay the next fetch.
    pool = new_lookup_pool()

    async def guard(route):
        await _guard_route(route, pool)

    try:
        await context.route("**/*", guard)   # context-level: popups too
        page = await context.new_page()
        await page.goto(url, wait_until=wait_until, timeout=timeout_ms)
        return await _poll_until_stable(page, url, poll_budget_ms, poll_interval_ms)
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


class _TooLarge(Exception):
    """The page exceeds _MAX_BODY_BYTES. Reported to the caller."""


class _Undecodable(Exception):
    """A content-encoding this tier will not decode. Falls through to the browser."""


# Same result as page.content(), but the size is checked inside the browser.
# page.content() copies the document here first, and that can cost far more
# memory than the document's size: on macOS, 100 MiB of page took 6.7 GiB.
# patchright evaluates this in an isolated world, so page scripts cannot
# replace the DOM accessors it uses.
_PAGE_HTML_JS = """max => {
    let html = document.doctype
        ? new XMLSerializer().serializeToString(document.doctype) : "";
    if (document.documentElement) html += document.documentElement.outerHTML;
    return html.length > max ? null : html;
}"""


async def _page_html(page: Page) -> str:
    html = await page.evaluate(_PAGE_HTML_JS, _MAX_BODY_BYTES)
    if html is None:
        raise _TooLarge(f"document larger than {_MAX_BODY_BYTES} characters")
    return html


async def _extract(html: str, url: str) -> str | None:
    """Run trafilatura off the event loop, on bounded input, with a deadline."""
    if len(html) > _MAX_BODY_BYTES:
        raise _TooLarge(f"document larger than {_MAX_BODY_BYTES} characters")
    return await asyncio.wait_for(
        asyncio.get_running_loop().run_in_executor(
            _extract_pool,
            lambda: trafilatura.extract(
                html, output_format="markdown", include_links=True, include_tables=True, url=url)),
        _EXTRACT_TIMEOUT)


def _page_charset(r: httpx.Response) -> str:
    """The encoding the response declares, if it is one we decode, else UTF-8."""
    try:
        name = codecs.lookup(r.charset_encoding or "utf-8").name
    except (LookupError, ValueError):       # unknown, or not a possible name
        return "utf-8"
    return name if name in _CHARSETS else "utf-8"


async def _guarded_get(client: httpx.AsyncClient, url: str) -> tuple[httpx.Response, str]:
    """GET with manual, SSRF-guarded redirect following.

    The client is configured with follow_redirects=False so no hop is taken
    without vetting. Every hop (including the first) is checked against the
    SSRF guard before the request goes out; a redirect to a disallowed
    address raises SSRFError rather than being followed. httpx still resolves
    the Location into an absolute URL on next_request, so relative redirects
    are handled correctly.
    """
    current = url
    for _ in range(_MAX_REDIRECTS + 1):
        await assert_url_allowed(current)
        async with client.stream(
            "GET",
            current,
            headers={"Accept": _ACCEPT_HEADER, "Accept-Encoding": "gzip, deflate"},
            timeout=_FAST_PATH_TIMEOUT,
        ) as r:
            if r.is_redirect and r.has_redirect_location:
                current = str(r.next_request.url)
                continue
            encoding = r.headers.get("content-encoding", "").strip().lower()
            if encoding not in _DECODABLE:
                raise _Undecodable(f"content-encoding {encoding[:100]!r} not accepted")
            body = bytearray()
            async for chunk in r.aiter_bytes():      # decoded bytes: counts inflated size
                body += chunk
                if len(body) > _MAX_BODY_BYTES:
                    raise _TooLarge(f"response larger than {_MAX_BODY_BYTES} bytes")
            return r, bytes(body).decode(_page_charset(r), errors="replace")
    raise SSRFError(f"too many redirects following {url}")


async def _try_http(url: str) -> str | None:
    """Attempt to satisfy the request without launching a browser.

    Tier 1: if the server responds with Content-Type: text/markdown, return
    the body directly (Cloudflare Markdown for Agents and similar). The same
    goes for text/plain, unless the body is really an HTML page.

    Tier 2: if the server returns HTML, try trafilatura on it. Pages with
    static prose content (example.com, docs sites, blogs) yield clean
    markdown here. JS-rendered pages return None from trafilatura and fall
    through to the browser tier.

    Redirects are followed manually so each hop is SSRF-checked; a blocked
    hop raises SSRFError (surfaced to the caller as a refusal) rather than
    silently falling through. Any other network error returns None so the
    browser tier is tried.
    """
    try:
        proxy = await _get_proxy("http")
        async with httpx.AsyncClient(
            follow_redirects=False,
            trust_env=False,
            proxy=f"http://127.0.0.1:{proxy.port}",
        ) as client:
            r, text = await asyncio.wait_for(_guarded_get(client, url), _HTTP_DEADLINE)
        if not r.is_success:
            return None
        content_type = r.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if content_type == "text/markdown":
            logger.debug("fast-path tier 1: native markdown from %s", url)
            return text
        # Many sites send Markdown as text/plain. Parsing it as HTML loses its
        # line breaks and indentation, and anything that looks like a tag.
        if content_type == "text/plain" and text.strip() and not _HTML_PAGE.match(text):
            logger.debug("fast-path tier 1: plain text from %s", url)
            return text
        md = await _extract(text, url)
        if md:
            js_stub = len(md) < _MIN_EXTRACTED_CHARS and "javascript" in md.lower()
            sparse = len(md) < _MIN_EXTRACTED_CHARS and len(text) > _MIN_RAW_BYTES
            if js_stub or sparse:
                logger.debug("fast-path tier 2: JS shell detected, falling through to browser at %s", url)
            else:
                logger.debug("fast-path tier 2: trafilatura extracted from plain HTTP at %s", url)
                return md
    except (SSRFError, _TooLarge):
        raise
    except Exception:
        pass
    return None


async def _poll_until_stable(
    page: Page,
    url: str,
    budget_ms: int,
    interval_ms: int,
) -> str | None:
    """Poll the page DOM and run trafilatura, returning as soon as the
    extraction stabilizes across two consecutive polls. Returns None if
    the budget exhausts without producing stable non-empty content.

    The "two consecutive identical extractions" rule handles three cases
    naturally:

    - Bot challenges return some extractable text but it's the challenge
      page; we keep polling until the challenge resolves and the real
      article DOM appears.
    - Progressively rendered SPAs return growing content across polls;
      we keep polling until content stops growing.
    - Truly empty pages (404, paywall, image-only) return None on every
      poll; we time out and surface "no extractable content".

    Future enhancement (Option B): if extraction returns None for the
    first few polls, that's likely a bot challenge in progress, and the
    budget could be auto-extended on the first non-None extraction. Not
    implemented now because explicit poll_budget_ms keeps the behavior
    predictable; if user experience reveals that callers consistently
    need to bump poll_budget_ms for bot-protected sites, this is the
    cleanest place to add adaptive behavior.
    """
    deadline = time.monotonic() + budget_ms / 1000.0
    interval = interval_ms / 1000.0
    last_md: str | None = None

    while True:
        html = await _page_html(page)
        md = await _extract(html, url)

        # Content has stabilized when this poll produces non-empty content
        # that matches the previous poll exactly.
        if md and md == last_md:
            return md

        if time.monotonic() >= deadline:
            # Budget exhausted; return whatever we have (may be None).
            return md

        last_md = md
        await asyncio.sleep(interval)


def main() -> None:
    """Entry point for the web-to-markdown-mcp script."""
    mcp.run()


if __name__ == "__main__":
    main()
