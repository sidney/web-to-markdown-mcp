# Security & design notes

This documents the security-relevant design of web-to-markdown-mcp: what the
threats are, how the code defends against them, what is deliberately left
open, and the operational knobs that affect the tradeoffs. Read this before
changing the fetch path (`server.py`), the egress proxy (`_egress.py`), the URL
guard (`_ssrf.py`), or the HTTP entrypoint (`serve_http.py`).

## Threat model

The server fetches arbitrary URLs and returns their rendered content. Two
properties make that dangerous:

1. **It is general-purpose** — there is no domain allowlist. Any URL the
   caller supplies (or any URL a fetched page redirects to) gets fetched.
2. **It is exposed as a network service** — `serve_http.py` runs it behind a
   Cloudflare tunnel so the mobile client can reach it. Anyone who reaches
   the endpoint can ask it to fetch things *from where the server sits*.

Together these create a Server-Side Request Forgery (SSRF) risk: without a
control, the server could be used to reach internal services, other hosts on
the box's network, or the cloud metadata endpoint (`169.254.169.254`), and
return their contents. On the deploy box the server also has egress through a
VPN, so it is additionally a potential open proxy.

A fetched page is hostile input in its own right: it runs script in our browser,
so it can also try to exhaust the server or exploit Chromium.

The main controls:

- The **`?key=` gate** (`serve_http.py`) is the sole authentication. The
  mobile MCP client cannot send custom headers, so the key rides in the query
  string. This is what stops the endpoint being an open proxy.
- The **egress proxy** (`_egress.py`) is what stops the fetcher reaching
  internal/link-local/loopback targets regardless of who is authenticated.
  It is load-bearing precisely *because* there is no domain allowlist.
- **Hard limits** (`server.py`) bound the size and time of each fetch.
- **Chromium's sandbox** confines a compromised renderer.

## SSRF: one control at the socket, one check at the URL

### The egress proxy is the control

`_egress.PinningProxy` is a small forward proxy on a random loopback port. httpx
and Chromium are each configured to send everything through one (they have one
each, for the reason given under "Slow DNS" below). For each connection it
resolves the host once, classifies every address it got, and connects to a vetted
address itself. If there are several it tries the next after 0.25 s, alternating
IPv6 and IPv4, so one that never answers does not use up the fetch's time.

The decision is made on the address actually dialled, so it does not depend on
how a URL was spelled, which parser read it, what triggered the request, or
whether DNS changes its answer afterwards. If *any* resolved address is
disallowed, the connection is refused.

These settings in `server.py` keep requests from going around the proxy or the
URL guard. Do not remove any of them:

| Setting | Without it |
| --- | --- |
| Chromium proxy bypass `<-loopback>` | Chromium connects to localhost directly. |
| `--force-webrtc-ip-handling-policy=disable_non_proxied_udp` | WebRTC sends UDP directly. (The similarly named `--webrtc-ip-handling-policy` does not stop it.) |
| httpx `trust_env=False` | `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` could redirect or exempt requests. |
| `service_workers="block"` | Service-worker requests are not offered to the URL guard. |

What counts as disallowed (`_egress.reason_disallowed`): loopback, link-local
(includes the `169.254.169.254` metadata IP), private (RFC1918 + ULA), reserved,
multicast, unspecified, site-local (`fec0::/10`), and anything else that is not
globally routable, such as `100.64.0.0/10` (CGNAT, Tailscale). It unwraps
IPv4-mapped, 6to4, Teredo and NAT64 IPv6 and classifies the embedded IPv4.

### The URL guard is a second layer

`_ssrf.assert_url_allowed` applies the same classification to a URL before a
request is made. It gives the caller a clear refusal, and it is where non-http(s)
schemes are rejected. It runs on:

1. **Tool input**, before any network activity. The URL is first converted to
   httpx's canonical form, so the guard and the fetch tiers read the same host.
2. **Every httpx redirect hop.** `_guarded_get` follows redirects manually.
3. **Browser requests that Chromium offers to `context.route`** (`_guard_route`).

It is **not sufficient by itself**. Chromium never offers redirect hops,
WebSockets, prefetches, prerenders or WebRTC to a route handler, and the guard's
DNS lookup is separate from the connection's. Up to v0.7.0's pre-release code
this guard was the only control, and all of those got past it.

Integer, hex, octal and short IPv4 forms (`http://2130706433/`,
`http://01200000001/`) are resolved with `getaddrinfo`, the way the connection
resolves them. Do not add a hand-written parser for them: an earlier one read a
leading zero as decimal and let `01200000001` through to `10.0.0.1`.

## Limits on each fetch

Constants in `server.py`. Tool arguments are clamped and cannot raise them.

| Limit | Value | Why |
| --- | --- | --- |
| Page size, after decompression and for the rendered page | 5 MiB (`WTM_MAX_BODY_BYTES`) | Bounds memory and extraction time. The largest real page measured was 4.1 MiB. |
| Accepted content encodings (httpx tier) | one layer of gzip or deflate | A 2 KiB `gzip, gzip` response used 3 GiB of memory. |
| Accepted charsets (httpx tier) | those browsers support (`_CHARSETS`); others are read as UTF-8 | Python's `punycode` codec takes quadratic time: a 5 MiB page declaring it froze the server for over 4 minutes. |
| Whole httpx tier, all redirects | 20 s | httpx's own timeout is per read. |
| One extraction | 20 s | |
| `timeout_ms` / `poll_budget_ms` | at most 120 s / 30 s | One call cannot hold the browser for longer. |
| Whole browser fetch | the two above + 10 s | A page that hangs loses the browser slot. |
| Waiting for the browser slot | 30 s | |

- **Extraction runs in its own threads.** On the event loop, one 8 MiB page
  stopped the whole server for 41 s. A timed-out extraction keeps its thread
  until it finishes.
- **A deadline cannot interrupt a decoder.** Decoding runs in C on the event loop
  and holds the GIL, so moving it to a thread would not help either. Time a codec
  on hostile input before adding it to `_CHARSETS`.
- **Slow DNS is kept to the page that caused it.** A lookup holds a thread until
  the resolver gives up, and nothing can interrupt it. If a page's lookups shared
  threads with other fetches, a page naming many hosts that never resolve would
  stop them all. So the httpx tier and the browser use separate proxies with
  separate threads; the URL guard's lookups for a page, and the browser's proxy,
  get new threads for each fetch; and lookups still queued are dropped when the
  page goes away. Do not move any of these to the default thread pool.
- **The size of a rendered page is checked inside the browser** (`_page_html`).
  Do not replace it with `page.content()`, which copies the document into this
  process first: on macOS a 100 MiB page used 6.7 GiB here.

## Chromium sandbox

Chromium runs with its sandbox on. Playwright's default is off. On Linux the
sandbox needs unprivileged user namespaces, which some environments restrict:
Ubuntu 23.10 and later (through AppArmor), Docker's default seccomp profile, and
anything running as root. Browser-tier fetches then fail with an error that
names `WTM_CHROMIUM_SANDBOX`; tiers 1 and 2 are unaffected.

Prefer allowing user namespaces for the Chromium binary. On Ubuntu that takes an
AppArmor profile. This one, saved as `/etc/apparmor.d/wtm-chromium`, is for
browsers installed with `PLAYWRIGHT_BROWSERS_PATH=/opt/wtm/browsers`; change the
path to match yours:

```
abi <abi/4.0>,
include <tunables/global>

profile wtm-chromium /opt/wtm/browsers/chromium*/*/{chrome,headless_shell,chrome-headless-shell} flags=(unconfined) {
  userns,

  include if exists <local/wtm-chromium>
}
```

Load it with `sudo apparmor_parser -r -W /etc/apparmor.d/wtm-chromium`; it is loaded
at boot from then on. Like Ubuntu's own profile for Chrome it restricts nothing,
and only exempts these programs from the user namespace rule. Keep the browsers
where only root can write: whoever can replace a file at that path gets the
exemption too. The default location, `~/.cache/ms-playwright`, does not meet that.
Tested on Ubuntu 24.04 (ARM64), including in a systemd service with
`ProtectSystem=strict`.

`WTM_CHROMIUM_SANDBOX=0` turns the sandbox off; a renderer exploit then has every
right this process has, so use it only where the service account and host are
themselves confined.

## HTTP auth model (`serve_http.py`)

- **Key gate**: `?key=` compared in constant time against a key file (one key
  per line). The file is re-read when its mtime changes, so keys **rotate
  without a restart** — add a new line, switch the connector URL, remove the
  old line.
- **Fail closed**: a missing or empty key file means every request is 401.
- **Rate limit**: per-IP token bucket, IPv6 by /64. `cf-connecting-ip` is
  believed only when the connection comes from loopback, where cloudflared runs;
  otherwise the peer address is used. `x-forwarded-for` is ignored. Any other
  local process can still choose its own identity.
- **Log scrubbing**: uvicorn access logging is off and a logging filter
  replaces whole query strings with `REDACTED`, because the gate also accepts
  the parameter name percent-encoded. Note this only controls *our* process —
  **cloudflared can log the query string itself**, so check its logging config
  on the box; the key gate's secrecy depends on it too.
- **Host/origin protection**: FastMCP's HTTP transport rejects requests whose
  `Host` isn't allow-listed (421) or whose `Origin` isn't allowed (403).
  `WTM_ALLOWED_HOSTS` must include the tunnel hostname on deploy or every
  request gets a 421 — the classic "works on localhost, breaks behind the
  tunnel" trap. The accepted origins are `https://` plus each of those hosts, and
  the server's own `http://` origin. It needs fastmcp 3.4.3 or later; with an older one the server
  refuses to start rather than run without the check.
- **Streaming safety**: the gate is pure ASGI, not Starlette
  `BaseHTTPMiddleware`, which would buffer and break the streamable-HTTP event
  stream. It forwards the `lifespan` scope untouched — load-bearing,
  because FastMCP's session manager raises "task group not initialized" on
  every request if its lifespan doesn't run. WebSocket upgrades are refused.

## Operational notes (tunables)

| Env var | Default | Effect |
| --- | --- | --- |
| `WTM_BROWSER_CONCURRENCY` | `1` | Size of `_fetch_semaphore`. One headless page at a time bounds RAM/CPU on the 2-vCPU box. Tiers 1–2 (httpx) stay concurrent. |
| `WTM_MAX_BODY_BYTES` | `5242880` | Largest page accepted. Extraction time grows faster than page size. |
| `WTM_CHROMIUM_SANDBOX` | `1` | `0` turns Chromium's sandbox off (see above). |
| `WTM_SSRF_CACHE_TTL` | `60` | Seconds the URL guard caches a host's allow/deny decision. The egress proxy does not cache, so this does not weaken it. |
| `WTM_ALLOWED_HOSTS` | `127.0.0.1,localhost` | Host/origin allowlist. Add the tunnel hostname on deploy. |
| `WTM_RATE_CAPACITY` / `WTM_RATE_REFILL` | `20` / `0.5` | Token-bucket burst / refill-per-second. |

**Route-guard overhead**: routing every subresource through Python adds latency
on heavy tier-3 pages. If it bites, the pattern can be narrowed: the egress proxy
still refuses internal addresses. Do not assume a subresource response cannot
reach the caller, though. Page script can write anything it can read into the
document that is extracted.

**Limit the service's memory in the OS.** See the first residual below.

## Known residuals (deliberately open)

- **Large request bodies cost memory here.** Playwright passes the body of a
  page's requests to this process, and we found no option to prevent it. A page
  that sent a 20 MiB POST used 80 MiB on Linux, released afterwards, and 1.7 GiB
  on macOS, which the process kept and reused for later pages. *Backstop*: a
  memory limit on the service, such as systemd's `MemoryMax=`.
- **Lookups already running outlive the page.** Up to 32 threads from one page can
  stay until the resolver gives up on them. They are idle and delay nothing else.
- **Extraction time within the limits.** A page under the size cap can keep an
  extraction thread busy for longer than the 20 s the caller waits.
- **The egress proxy accepts any local client.** Another process on the host can
  use it to reach public addresses, with this process's network identity (on the
  deploy box, its VPN egress). It refuses internal addresses for them too.
- **Upstream proxies are not supported.** `HTTP_PROXY` and `HTTPS_PROXY` are
  ignored: a request handed to another proxy is resolved there, where this
  process cannot check it.
- **Public addresses are all allowed**, including this network's own public
  address, so a router that exposes a service on it is reachable.

## Packaging & entrypoints

- `_ssrf.py` is imported relatively (`from ._ssrf import ...`) and **must sit
  in the package next to `server.py`**. Running `server.py` as a loose script
  rather than via the installed package breaks that import; go through the
  package entrypoints.
- Two entrypoints share one `FastMCP` instance:
  - `server.main` → `mcp.run()` (stdio) — local Claude Desktop on the Mac.
  - `serve_http.main` → uvicorn over streamable HTTP — the deploy box.
- `uvicorn` is only needed by the HTTP entrypoint but is a normal dependency, so
  both entrypoints work after a plain install.
- **Releases**: pushing a `v*` tag runs `.github/workflows/publish.yml`. It runs
  the tests that need no browser, checks that the tag is on `main` and matches
  every version number, builds with hash-pinned tools, and publishes from a
  separate job that is the only one able to authenticate to PyPI. Run the
  browser tests locally before tagging: `pytest -m browser`. They fail if
  Chromium is installed but cannot start, because a page that was never opened
  would otherwise count as a blocked attack.
