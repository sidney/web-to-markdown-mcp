"""Tests for the HTTP fast-path tiers (_try_http)."""
import httpx
import pytest
import respx

from web_to_markdown_mcp.server import _ACCEPT_HEADER, _try_http


# --- Tier 1: native text/markdown ---

async def test_returns_body_on_text_markdown():
    with respx.mock:
        respx.get("https://example.com/").mock(
            return_value=httpx.Response(200, text="# Hello", headers={"content-type": "text/markdown"})
        )
        result = await _try_http("https://example.com/")
    assert result == "# Hello"


async def test_returns_body_on_text_markdown_with_charset():
    with respx.mock:
        respx.get("https://example.com/").mock(
            return_value=httpx.Response(
                200, text="# Hello", headers={"content-type": "text/markdown; charset=utf-8"}
            )
        )
        result = await _try_http("https://example.com/")
    assert result == "# Hello"


# --- Tier 1: text/plain, which is how many sites send Markdown ---

PLAIN = "# Setup\n\nCall `my_func` with *args*:\n\n```js\nfunction f() {\n  return <App />;\n}\n```\n"


async def _fetch(body: str, content_type: str) -> str | None:
    with respx.mock:
        respx.get("https://example.com/").mock(
            return_value=httpx.Response(200, text=body, headers={"content-type": content_type})
        )
        return await _try_http("https://example.com/")


@pytest.mark.parametrize("content_type", ["text/plain", "text/plain; charset=utf-8", "Text/Plain;charset=UTF-8"])
async def test_returns_plain_text_unchanged(content_type):
    assert await _fetch(PLAIN, content_type) == PLAIN


async def test_plain_text_that_starts_with_an_html_tag_is_unchanged():
    """READMEs often open with a centred logo. That does not make them HTML pages."""
    readme = '<p align="center"><img src="logo.png"></p>\n\n' + PLAIN
    assert await _fetch(readme, "text/plain") == readme


async def test_short_plain_text_is_not_taken_for_a_js_shell():
    text = "This project needs JavaScript.\n"
    assert await _fetch(text, "text/plain") == text


@pytest.mark.parametrize("start", ["<!DOCTYPE html><html>", "\ufeff\n <!doctype HTML>\n<html>", '<html lang="en">'])
async def test_html_page_labelled_plain_text_is_extracted(start):
    page = start + "<body><article><p>Hello world, this is real content.</p></article></body></html>"
    result = await _fetch(page, "text/plain")
    assert "Hello world" in result
    assert "<" not in result


async def test_empty_plain_text_falls_through():
    assert await _fetch(" \n", "text/plain") is None


# --- Tier 2: trafilatura extraction from plain HTML ---

async def test_returns_extracted_markdown_from_html():
    html = "<html><body><article><p>Hello world, this is real content.</p></article></body></html>"
    with respx.mock:
        respx.get("https://example.com/").mock(
            return_value=httpx.Response(200, text=html, headers={"content-type": "text/html"})
        )
        result = await _try_http("https://example.com/")
    assert result is not None
    assert "Hello world" in result


async def test_returns_none_when_trafilatura_finds_nothing():
    html = "<html><body><script>app.render()</script></body></html>"
    with respx.mock:
        respx.get("https://example.com/").mock(
            return_value=httpx.Response(200, text=html, headers={"content-type": "text/html"})
        )
        result = await _try_http("https://example.com/")
    assert result is None


async def test_returns_none_for_js_shell_with_sparse_extraction():
    """Large HTML with tiny extracted content (JS SPA stub) falls through to browser."""
    stub_text = "You need to enable JavaScript to run this app."
    script_tags = "<script src='chunk.js'></script>" * 200
    large_html = f"<html><head>{script_tags}</head><body><div id='root'><p>{stub_text}</p></div></body></html>"
    with respx.mock:
        respx.get("https://example.com/").mock(
            return_value=httpx.Response(200, text=large_html, headers={"content-type": "text/html"})
        )
        result = await _try_http("https://example.com/")
    assert result is None


async def test_returns_none_for_small_js_shell_with_javascript_stub():
    """Tiny HTML with a 'enable JavaScript' stub falls through to browser regardless of raw size."""
    stub_text = "You need to enable JavaScript to run this app."
    small_html = f"<html><body><div id='root'><p>{stub_text}</p></div></body></html>"
    with respx.mock:
        respx.get("https://example.com/").mock(
            return_value=httpx.Response(200, text=small_html, headers={"content-type": "text/html"})
        )
        result = await _try_http("https://example.com/")
    assert result is None


async def test_returns_short_extraction_from_small_html():
    """Short extracted content from small HTML (e.g. example.com) is kept, not discarded."""
    short_html = "<html><body><p>" + "Real content. " * 5 + "</p></body></html>"
    with respx.mock:
        respx.get("https://example.com/").mock(
            return_value=httpx.Response(200, text=short_html, headers={"content-type": "text/html"})
        )
        result = await _try_http("https://example.com/")
    # Small raw HTML means the short extraction is credible, not a JS stub
    assert result is not None


# --- Error cases ---

async def test_returns_none_on_404():
    with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(404))
        result = await _try_http("https://example.com/")
    assert result is None


async def test_returns_none_on_500():
    with respx.mock:
        respx.get("https://example.com/").mock(return_value=httpx.Response(500))
        result = await _try_http("https://example.com/")
    assert result is None


async def test_returns_none_on_connection_error():
    with respx.mock:
        respx.get("https://example.com/").mock(side_effect=httpx.ConnectError("refused"))
        result = await _try_http("https://example.com/")
    assert result is None


async def test_returns_none_on_timeout():
    with respx.mock:
        respx.get("https://example.com/").mock(side_effect=httpx.TimeoutException("timed out"))
        result = await _try_http("https://example.com/")
    assert result is None


async def test_sends_correct_accept_header():
    with respx.mock:
        route = respx.get("https://example.com/").mock(
            return_value=httpx.Response(200, text="# Hello", headers={"content-type": "text/markdown"})
        )
        await _try_http("https://example.com/")
    assert route.calls[0].request.headers["accept"] == _ACCEPT_HEADER
