"""HTTP entrypoint for web-to-markdown-mcp.

Serves the existing FastMCP app over streamable HTTP so the Claude mobile
app can reach it as a remote connector, wrapped in a query-string API-key
gate and a per-IP rate limiter. The stdio entrypoint (server.main) is left
untouched and still used for local Claude Desktop on the Mac.

Why a query-string key and not a header: the mobile MCP client cannot send
custom headers (the same reason Cloudflare Access Passkey won't work here),
so `?key=` in the URL is the only gate it can carry. Same pattern already
proven with Open Brain.

Design notes worth remembering:
  * The wrapper is PURE ASGI, not Starlette BaseHTTPMiddleware. BaseHTTP-
    Middleware buffers responses and breaks the streamable-HTTP event
    stream; a pure-ASGI callable that only inspects the request and either
    short-circuits or passes the scope through does not.
  * It forwards the lifespan scope untouched. That is load-bearing: FastMCP's
    streamable-HTTP session manager raises "task group not initialized" on
    every request if its lifespan does not run, and the lifespan only runs if
    that scope reaches the inner app. WebSocket scopes are refused: nothing
    behind the gate speaks WebSocket, and forwarding them would skip the key
    check and the rate limit.
  * /.well-known/* is answered 404 by the gate itself, BEFORE the key check.
    This is the one deliberate hole in an otherwise fail-closed gate, so it
    is worth understanding rather than trimming. The connector-registration
    flow probes those paths with NO query string, so it cannot present
    ?key=. A 401 there reads to the client as "OAuth is required but its
    metadata is undiscoverable", which is a dead end rather than a retry --
    this is exactly what broke Open Brain's registration. 404 says plainly
    "this server does not do OAuth", and the client falls back to using the
    URL it was handed, key and all. The hole exposes no tool, no data and no
    MCP endpoint; it returns a fixed 404 body and never reads the key file.
    404 also avoids the /.well-known/openid-configuration trap: anything
    served there is validated strictly as OIDC discovery, and a malformed
    document dead-ends the client silently instead of erroring usefully.
  * LOGGING NEEDS EXPLICIT SETUP AND THE FAILURE IS SILENT. Nothing else in
    this process attaches a handler for the web_to_markdown_mcp logger, and
    uvicorn.run(log_level=...) configures only uvicorn's OWN loggers through
    its dictConfig. Without _configure_logging() below, records from this
    module find no handler anywhere in the chain and fall to
    logging.lastResort, which is hard-wired to WARNING -- so the 401
    warnings reach the journal while every logger.info() disappears without
    trace. Observed exactly that way on 2026-07-26: the 404 branch ran and
    answered on the wire, and its INFO line never appeared. The tell is
    formatting, if it happens again: lastResort emits a bare message with no
    level prefix, whereas uvicorn's configured handler pads "INFO:     ".
  * Fail closed: if the key file is missing or empty, every request is 401.
    (The /.well-known/ 404 above is the sole exception, and it never
    consults the key file at all.)

Config via environment (all optional except you must create the key file):
  WTM_HTTP_HOST      bind address           default 127.0.0.1 (localhost only)
  WTM_HTTP_PORT      bind port              default 8787
  WTM_MCP_PATH       endpoint path          default /mcp
  WTM_KEYFILE        path to key file       default /etc/web-to-markdown/keys
  WTM_ALLOWED_HOSTS  comma list for host/   default 127.0.0.1,localhost
                     origin protection      (ADD the tunnel hostname on deploy,
                                            or every request gets a 421)
  WTM_RATE_CAPACITY  token-bucket burst     default 20
  WTM_RATE_REFILL    tokens refilled/sec    default 0.5  (~30/min steady)
  WTM_LOG_LEVEL      level for THIS package default INFO  (not uvicorn's)

Key file format: one key per line, blank lines and #-comments ignored.
Multiple lines let you rotate with overlap (add new, switch client, remove
old) without a restart -- the file is re-read whenever its mtime changes.
"""
from __future__ import annotations

import hmac
import inspect
import ipaddress
import json
import logging
import os
import re
import time
from collections import OrderedDict
from pathlib import Path
from urllib.parse import parse_qs

import uvicorn

from web_to_markdown_mcp.server import mcp

logger = logging.getLogger("web_to_markdown_mcp.http")

# --- configuration ---------------------------------------------------------
HOST = os.environ.get("WTM_HTTP_HOST", "127.0.0.1")
PORT = int(os.environ.get("WTM_HTTP_PORT", "8787"))
MCP_PATH = os.environ.get("WTM_MCP_PATH", "/mcp")
KEYFILE = Path(os.environ.get("WTM_KEYFILE", "/etc/web-to-markdown/keys"))
ALLOWED_HOSTS = [h.strip() for h in os.environ.get(
    "WTM_ALLOWED_HOSTS", "127.0.0.1,localhost").split(",") if h.strip()]
RATE_CAPACITY = float(os.environ.get("WTM_RATE_CAPACITY", "20"))
RATE_REFILL = float(os.environ.get("WTM_RATE_REFILL", "0.5"))
LOG_LEVEL = os.environ.get("WTM_LOG_LEVEL", "INFO").upper()

# --- key loading (rotatable without restart, cached by mtime) --------------
_keys_cache: tuple[float, frozenset[str]] = (-1.0, frozenset())


def _load_keys() -> frozenset[str]:
    global _keys_cache
    try:
        mtime = KEYFILE.stat().st_mtime
    except OSError:
        return frozenset()  # missing file -> fail closed
    if mtime == _keys_cache[0]:
        return _keys_cache[1]
    keys = frozenset(
        ln.strip() for ln in KEYFILE.read_text().splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    )
    _keys_cache = (mtime, keys)
    return keys


def _key_ok(presented: str) -> bool:
    if not presented:
        return False
    # constant-time compare against every valid key (avoid timing leaks).
    # Compare BYTES: compare_digest raises TypeError on non-ASCII str.
    p = presented.encode("utf-8", "replace")
    return any(hmac.compare_digest(p, k.encode("utf-8")) for k in _load_keys())


# --- rate limiting (per-IP token bucket, in-process) -----------------------
_MAX_BUCKETS = 4096
_buckets: OrderedDict[str, tuple[float, float]] = OrderedDict()  # identity -> (tokens, last_ts), LRU order
# Peers whose CF-Connecting-IP header is believed: cloudflared on this host.
_TRUSTED_PEERS = {"127.0.0.1", "::1"}


def _rate_ok(identity: str) -> bool:
    now = time.monotonic()
    tokens, last = _buckets.pop(identity, (RATE_CAPACITY, now))
    tokens = min(RATE_CAPACITY, tokens + (now - last) * RATE_REFILL)
    ok = tokens >= 1.0
    _buckets[identity] = (tokens - 1.0 if ok else tokens, now)   # re-insert = most recent
    while len(_buckets) > _MAX_BUCKETS:                          # O(1) bound, no scans
        _buckets.popitem(last=False)
    return ok


def _client_ip(scope) -> str:
    """Rate-limit identity. The socket peer, unless the peer is the local
    tunnel daemon, in which case its CF-Connecting-IP. IPv6 is keyed by /64."""
    ident = str((scope.get("client") or ("unknown",))[0])
    if ident in _TRUSTED_PEERS:
        for k, v in scope.get("headers", []):
            if k.lower() == b"cf-connecting-ip":
                ident = v.decode("latin-1").strip()
                break
    try:
        ip = ipaddress.ip_address(ident)
    except ValueError:
        return ident[:64]
    if ip.version == 6:
        return str(ipaddress.ip_network((ip, 64), strict=False).network_address) + "/64"
    return str(ip)


# --- log scrubbing: never let ?key=... survive into a log line -------------
# The whole query string goes, not just key=: the gate accepts the parameter
# name percent-encoded (?%6Bey=...), which a name-matching pattern misses.
_KEY_RE = re.compile(r"(\?)[^\s\"']+")


class _ScrubKeyFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str) and "?" in record.msg:
            record.msg = _KEY_RE.sub(r"\1REDACTED", record.msg)
        if isinstance(record.args, tuple):
            record.args = tuple(
                _KEY_RE.sub(r"\1REDACTED", a) if isinstance(a, str) else a
                for a in record.args
            )
        return True


def _configure_logging() -> None:
    """Attach a handler and a level for this package's logger.

    See the LOGGING note in the module docstring for why this is needed at
    all. Two choices here are deliberate.

    SCOPED TO THIS PACKAGE, not logging.basicConfig(). basicConfig would work
    and is one line shorter, but it sets the level on the ROOT logger, which
    turns on INFO for every library in the process -- httpx and patchright
    among them. Those log the URLs being fetched, and a page-fetching service
    writing its target URLs into the system journal is the last thing wanted.

    THE SCRUB FILTER GOES ON THE HANDLER, not only on loggers. A filter
    attached to a logger is consulted only for records logged through that
    logger DIRECTLY: callHandlers walks ancestors collecting their HANDLERS
    and never re-applies ancestor loggers' filters. A scrub filter on the
    root logger therefore never sees a child's records -- a no-op dressed up
    as protection. On the handler it sees every record that reaches it, no
    matter which child logger produced it.
    """
    scrub = _ScrubKeyFilter()

    pkg = logging.getLogger("web_to_markdown_mcp")
    pkg.setLevel(LOG_LEVEL)
    if not pkg.handlers:
        h = logging.StreamHandler()  # stderr -> journal under systemd
        h.setFormatter(logging.Formatter("%(levelname)s: %(name)s: %(message)s"))
        h.addFilter(scrub)
        pkg.addHandler(h)
    # It has its own handler now, so reaching root gains nothing, and
    # propagating would double every line if anything ever calls basicConfig.
    pkg.propagate = False

    # uvicorn's loggers get their handlers from its own dictConfig, which
    # this process does not own, so the logger is the only place to scrub.
    for name in ("uvicorn", "uvicorn.access", "uvicorn.error"):
        logging.getLogger(name).addFilter(scrub)


# --- the gate (pure ASGI) --------------------------------------------------
async def _send_json(send, status: int, body: dict) -> None:
    data = json.dumps(body).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", str(len(data)).encode())]})
    await send({"type": "http.response.body", "body": data})


# Discovery paths the client probes before it can present a key. Matched on
# the ASGI scope path, which the server has already percent-decoded, so
# /%2Ewell-known/x arrives here as /.well-known/x and is caught. Kept narrow
# deliberately: anything this does NOT match falls through to the key gate
# and 401s, which is the safe direction to be wrong in.
_WELL_KNOWN = "/.well-known"


class Gate:
    """Rate-limit by IP, 404 the OAuth probes, then require a valid ?key=."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            # Load-bearing: FastMCP's session manager needs its lifespan.
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            # websocket (or anything else): nothing behind the gate speaks it.
            # Refuse here rather than forward an unauthenticated, unmetered scope.
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        if not _rate_ok(_client_ip(scope)):
            return await _send_json(send, 429, {"error": "rate limited"})
        # AFTER the rate limiter, BEFORE the key gate. After, because an
        # endpoint reachable without a key must still be metered -- an
        # unmetered hole is a hole. Before, because the whole point is that
        # these requests cannot carry a key. Registration sends a handful of
        # probes against a burst capacity of 20, so metering costs nothing.
        path = scope.get("path", "")
        if path == _WELL_KNOWN or path.startswith(_WELL_KNOWN + "/"):
            # Logged at INFO on purpose: uvicorn runs with access_log=False,
            # so without this there is no evidence a probe ever arrived, and
            # "did the request reach the server at all" is the first question
            # when registration fails. These fire only during registration.
            logger.info("discovery probe %r -> 404 (no OAuth on this server)", path[:200])
            return await _send_json(send, 404, {"error": "not found"})
        key = parse_qs(scope.get("query_string", b"").decode("latin-1")).get("key", [""])[0]
        if not _key_ok(key):
            logger.warning("rejected %r (bad/missing key)", scope.get("path", "?")[:200])
            return await _send_json(send, 401, {"error": "unauthorized"})
        return await self.app(scope, receive, send)


# --- app construction (version-robust kwarg filtering) ---------------------
def _build_app():
    # The https origins have to be listed. FastMCP also accepts an Origin equal to
    # the request's own, but TLS ends at the tunnel, so it sees http:// there.
    want = dict(path=MCP_PATH, stateless_http=True, transport="http",
                host_origin_protection=True, allowed_hosts=ALLOWED_HOSTS,
                allowed_origins=[f"https://{h}" for h in ALLOWED_HOSTS])
    params = inspect.signature(mcp.http_app).parameters
    missing = [k for k in want if k not in params]
    if missing:
        # Fail closed: a version without these silently serves with no
        # Host/Origin check, which docs/security.md promises.
        raise SystemExit(f"installed fastmcp lacks http_app({', '.join(missing)}); upgrade fastmcp")
    return Gate(mcp.http_app(**want))


def main() -> None:
    _configure_logging()
    if not _load_keys():
        logger.warning("no keys loaded from %s -- every request will 401 until "
                       "you create it (one key per line)", KEYFILE)
    logger.info("serving MCP on http://%s:%s%s (allowed_hosts=%s)",
                HOST, PORT, MCP_PATH, ALLOWED_HOSTS)
    # proxy_headers=False: scope["client"] must be the real socket peer, because
    # _client_ip decides from it whether CF-Connecting-IP can be believed.
    uvicorn.run(_build_app(), host=HOST, port=PORT,
                log_level="info", access_log=False, proxy_headers=False)


if __name__ == "__main__":
    main()
