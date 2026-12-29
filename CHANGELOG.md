# Changelog

## v0.7.1 (2026-12-30)

### Fixed
- Pages sent as `text/plain` are returned unchanged. They were parsed as HTML, which garbled Markdown and code: line breaks, indentation and anything that looked like a tag were lost. An HTML page labelled `text/plain` is still extracted.

## v0.7.0 (2026-12-29)

Versions 0.5.0 to 0.6.0 have no protection against server-side request forgery (SSRF). A URL, or a page that redirects, could make them fetch services on the local machine or network and return the content, or read local files through `file://`. Upgrade if you fetch URLs or pages you do not control. See [GHSA-v7h4-px78-8w9p](https://github.com/sidney/web-to-markdown-mcp/security/advisories/GHSA-v7h4-px78-8w9p).

### Security
- All outbound connections, from httpx and from Chromium, go through a local egress proxy (`_egress.py`) that checks the address it is about to connect to and refuses loopback, private, link-local and other non-public ones. This covers redirects, popups, WebSockets, prefetches and DNS rebinding. WebRTC is restricted to the same proxy.
- SSRF guard (`_ssrf.py`) on the tool input, on every httpx redirect hop, and on the browser requests Chromium lets us intercept. Only `http` and `https` URLs are accepted.
- Chromium runs with its sandbox on.
- Limits on page size (5 MiB), on decompression, and on the total time of each fetch, so one page cannot freeze the server or hold the browser. Text extraction no longer runs on the event loop.
- A page can no longer freeze the server by declaring a `punycode` charset, or hold up other fetches by naming many hosts whose DNS never answers. Only charsets that browsers support are decoded; others are read as UTF-8.
- The release workflow publishes from a separate job, uses pinned actions and build tools, and refuses a tag that is not on `main` or does not match the package version.

### Added
- HTTP transport (`serve_http.py`, `web-to-markdown-http` entrypoint): serves the existing tool over streamable HTTP via uvicorn so remote clients (e.g. the mobile app) can reach it. Gated by a `?key=` query-string token (the only auth a headerless MCP client can carry), with keys read from a file and rotatable without restart, a per-IP rate limit, a Host/Origin allowlist (`WTM_ALLOWED_HOSTS`), query strings scrubbed from logs, and fail-closed on a missing key file.
- Browser-concurrency semaphore (`WTM_BROWSER_CONCURRENCY`, default 1): serializes headless Chromium to bound RAM/CPU; HTTP tiers stay concurrent.
- `docs/security.md`: the threat model, controls, tunables, and known residuals.

### Changed
- URLs on private networks and localhost are refused. There is no setting to allow them.
- Pages over 5 MiB are refused. `WTM_MAX_BODY_BYTES` changes the limit.
- On Linux, browser-tier fetches fail where Chromium's sandbox cannot start: as root, in Docker with its default settings, and on Ubuntu 23.10 or later without an AppArmor profile for Chromium. `WTM_CHROMIUM_SANDBOX=0` turns the sandbox off; see `docs/security.md` first.
- `HTTP_PROXY` and `HTTPS_PROXY` are ignored.
- If a site has several addresses, the next one is tried after 0.25 s, so a broken IPv6 route no longer makes a fetch fail or stall.
- `timeout_ms` is limited to 120000 and `poll_budget_ms` to 30000.
- Requires fastmcp 3.4.3 and patchright 1.58.0 or later.
- httpx fast-path now uses `follow_redirects=False` with a manual, per-hop guarded redirect loop.

## v0.6.0 (2026-04-28)

### Added
- Three-tier fetch strategy: native markdown fast-path → plain HTTP + trafilatura → headless browser. Most pages with static HTML content no longer require a browser at all.
- Persistent headless browser instance: Chromium launches lazily on the first browser-tier fetch and stays alive for the session. Subsequent browser-tier fetches pay only navigation time, not the ~2–5 s cold-start cost.
- JS shell detection heuristics: pages returning a "JavaScript required" stub are detected and routed to the browser tier rather than returning the stub as content. Two signals are used — sparse extraction relative to large raw HTML, and the presence of "javascript" in a short extraction.

### Changed
- Headed (`headless=False`) fetches remain one-off: a temporary browser is launched and closed per fetch. Headed mode is an infrequent escape hatch, not the common case, so it is not kept persistent.

## v0.5.1 (2026-04-27)

### Changed
- Added MCP registry verification string to README (required for registry submission).

## v0.5.0 (2026-04-27)

### Changed
- Renamed from `playwright-markdown-mcp` to `web-to-markdown-mcp`. Tool name (`fetch_url_as_markdown`) unchanged.
- Added GitHub Actions workflow for automated PyPI publishing via Trusted Publishers.
- Published to PyPI (`uvx web-to-markdown-mcp` now works for outside users).
- Registered on the [MCP registry](https://registry.modelcontextprotocol.io).

### Added
- `Accept: text/markdown` fast-path: if the server responds with `Content-Type: text/markdown` (e.g. Cloudflare Markdown for Agents), the body is returned immediately with no browser overhead.
- Unit test suite covering fast-path, content-stabilization polling, and the fetch tool.

## v0.4.0

### Added
- Content-stabilization polling: after navigation, polls the DOM and runs trafilatura, returning as soon as two consecutive polls produce the same extraction. Faster return for typical pages; more robust on slow SPAs and bot-challenge pages.

### Changed
- Default `wait_until` changed from `"load"` to `"domcontentloaded"` — polling handles the rest.
- Default `timeout_ms` raised from 30000 to 60000.

## v0.3.0

### Added
- `headless` parameter (default `true`): pass `false` to use a visible browser window for sites that block headless mode.

## v0.2.0

### Changed
- Switched from vanilla Playwright to [patchright](https://github.com/Kaliiiiiiiiii-Vinyzu/patchright) for anti-detection patches. Headless mode now passes Cloudflare bot detection on many sites that blocked vanilla headless Chromium.

## v0.1.0

Initial release. FastMCP server with a single `fetch_url_as_markdown` tool. Playwright + trafilatura, MIT licensed.
