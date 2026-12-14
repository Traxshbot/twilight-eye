from __future__ import annotations

import base64

import httpx
import mmh3
import pytest
import respx

from twilight.core.config import Settings
from twilight.core.ratelimit import TokenBucket
from twilight.scanners.http_probe import (
    HttpProbe,
    extract_title,
    favicon_hash,
    parse_set_cookie,
    port_scheme,
)


def test_title_extraction_and_helpers():
    assert extract_title(b"<html><head><title>  Hello   World </title></head></html>") == "Hello World"
    assert extract_title(b"<html><body>no title</body></html>") is None
    assert extract_title(b"<not html") is None or isinstance(extract_title(b"<not html"), str)
    assert port_scheme(443) == "https"
    assert port_scheme(8443) == "https"
    assert port_scheme(80) == "http"
    assert favicon_hash(b"abc") == mmh3.hash(base64.encodebytes(b"abc"))
    cookies = parse_set_cookie("session=abc; Path=/; HttpOnly, theme=dark; Path=/")
    assert cookies["session"] == "abc"
    assert cookies["theme"] == "dark"


@pytest.mark.asyncio
@respx.mock
async def test_http_probe_headers_title_favicon(settings: Settings):
    favicon = b"\x00\x00\x01\x00fake-icon-bytes"
    respx.head("http://example.com/").mock(
        return_value=httpx.Response(
            200,
            headers={"server": "nginx/1.24.0", "set-cookie": "sid=xyz; Path=/; HttpOnly"},
        )
    )
    respx.get("http://example.com/").mock(
        return_value=httpx.Response(
            200,
            html="<html><head><title>Acme Console</title></head><body>ok</body></html>",
            headers={"content-type": "text/html; charset=utf-8", "x-powered-by": "PHP/8.2.1"},
        )
    )
    respx.get("http://example.com/favicon.ico").mock(
        return_value=httpx.Response(
            200, content=favicon, headers={"content-type": "image/x-icon"}
        )
    )
    client = httpx.AsyncClient()
    probe = HttpProbe(settings, client=client, limiter=TokenBucket(10_000))
    result = await probe.probe("example.com", 80)
    await client.aclose()

    assert result.open
    assert result.status_code == 200
    assert result.title == "Acme Console"
    assert result.server == "nginx/1.24.0"
    assert result.headers["x-powered-by"] == "PHP/8.2.1"
    assert result.cookies["sid"] == "xyz"
    assert result.favicon_hash == favicon_hash(favicon)
    assert "Acme Console" in result.body_sample


@pytest.mark.asyncio
@respx.mock
async def test_http_probe_marks_unreachable_service(settings: Settings):
    respx.head("http://down.example.com/").mock(side_effect=httpx.ConnectError("refused"))
    respx.get("http://down.example.com/").mock(side_effect=httpx.ConnectError("refused"))
    client = httpx.AsyncClient()
    probe = HttpProbe(settings, client=client, limiter=TokenBucket(10_000))
    result = await probe.probe("down.example.com", 80)
    await client.aclose()
    assert not result.open
    assert result.error


@pytest.mark.asyncio
@respx.mock
async def test_http_probe_head_405_falls_back_to_get(settings: Settings):
    respx.head("http://fallback.example.com/").mock(return_value=httpx.Response(405))
    respx.get("http://fallback.example.com/").mock(
        return_value=httpx.Response(200, html="<title>Fallback</title>")
    )
    respx.get("http://fallback.example.com/favicon.ico").mock(
        return_value=httpx.Response(404)
    )
    client = httpx.AsyncClient()
    probe = HttpProbe(settings, client=client, limiter=TokenBucket(10_000))
    result = await probe.probe("fallback.example.com", 80)
    await client.aclose()
    assert result.open
    assert result.title == "Fallback"
