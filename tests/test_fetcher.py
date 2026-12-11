"""Unit tests for DNS-pinned HTTPS SSRF allowlist, 32 MiB bounded reads, and graceful handling."""

from __future__ import annotations

import gzip
import io
import json
import unittest
import urllib.error
import urllib.request
from typing import Any, Dict

from src.fetcher import (
    EndpointBlockedError,
    FetchError,
    HttpNotFoundError,
    RateLimitError,
    SSRFBlockedError,
    SafeRdapAsnFetcher,
    _decode_bounded_response,
    validate_and_resolve_url,
)


def _public_dns(_host: str, _port: int) -> list[str]:
    return ["193.0.6.139"]


def _private_dns(_host: str, _port: int) -> list[str]:
    return ["127.0.0.1"]


def _imds_dns(_host: str, _port: int) -> list[str]:
    return ["169.254.169.254"]


class _FakeHttpResponse:
    def __init__(
        self,
        body: bytes,
        status: int = 200,
        final_url: str = "https://rdap.verisign.com/com/v1/domain/example.com",
        headers: Dict[str, str] | None = None,
    ) -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        self._final_url = final_url
        self.headers = headers or {}

    def geturl(self) -> str:
        return self._final_url

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "_FakeHttpResponse":
        return self

    def __exit__(self, *args: Any) -> None:
        return None


class _FakeOpener:
    def __init__(self, handler: Any) -> None:
        self._handler = handler

    def open(self, req: urllib.request.Request, timeout: float = 20.0) -> Any:
        return self._handler(req, timeout)


class FetcherSecurityTests(unittest.TestCase):
    def test_allowlisted_official_urls_pass_and_pin_public_ips(self) -> None:
        valid_urls = [
            "https://rdap.org/domain/example.com",
            "https://rdap.org/ip/1.1.1.1",
            "https://rdap.verisign.com/com/v1/domain/cloudflare.com",
            "https://rdap.arin.net/registry/autnum/13335",
            "https://rdap.ripe.net/ip/193.0.6.139",
            "https://rdap.apnic.net/ip/1.1.1.1",
            "https://stat.ripe.net/data/network-info/data.json?resource=1.1.1.1",
            "https://stat.ripe.net/data/rpki-validation/data.json?resource=13335&prefix=1.1.1.0/24",
            "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS13335",
            "https://dns.google/resolve?name=example.com&type=A",
        ]
        for url in valid_urls:
            safe_url, host, pinned = validate_and_resolve_url(
                url, dns_resolver=_public_dns
            )
            self.assertEqual(safe_url, url)
            self.assertEqual(pinned, ["193.0.6.139"])
            self.assertTrue(host)

    def test_blocks_off_allowlist_hosts_schemes_ips_and_paths(self) -> None:
        blocked = [
            "http://rdap.org/domain/example.com",
            "https://rdap.org:8443/domain/example.com",
            "https://user:pass@rdap.org/domain/example.com",
            "https://rdap.org/domain/example.com#frag",
            "https://127.0.0.1/domain/example.com",
            "https://169.254.169.254/latest/meta-data/",
            "https://0x7f000001/domain/example.com",
            "https://localhost/domain/example.com",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://rdap.lacnic.net/rdap/ip/200.0.0.1",
            "https://evil.example.com/rdap",
            "https://rdap.org/../../etc/passwd",
            "https://stat.ripe.net/data/whois/data.json?resource=1.1.1.1",
            "https://dns.google/query?name=example.com",
        ]
        for bad_url in blocked:
            with self.assertRaises(SSRFBlockedError, msg=bad_url):
                validate_and_resolve_url(bad_url, dns_resolver=_public_dns)

    def test_blocks_dns_rebinding_to_private_and_imds_ips(self) -> None:
        with self.assertRaises(SSRFBlockedError):
            validate_and_resolve_url(
                "https://rdap.org/domain/example.com", dns_resolver=_private_dns
            )
        with self.assertRaises(SSRFBlockedError):
            validate_and_resolve_url(
                "https://stat.ripe.net/data/network-info/data.json?resource=1.1.1.1",
                dns_resolver=_imds_dns,
            )

    def test_blocks_off_allowlist_final_redirect_url(self) -> None:
        fetcher = SafeRdapAsnFetcher(
            dns_resolver=_public_dns,
            opener_factory=lambda: _FakeOpener(  # type: ignore[arg-type]
                lambda _req, _t: _FakeHttpResponse(
                    b'{"ok": true}',
                    final_url="https://rdap.afrinic.net/rdap/ip/196.0.0.1",
                )
            ),
        )
        with self.assertRaises(SSRFBlockedError):
            fetcher.get_json_with_meta("https://rdap.org/ip/196.0.0.1")

    def test_enforces_32mib_ceiling_and_gzip_bomb_limit(self) -> None:
        raw = b"A" * 2048
        gz = gzip.compress(raw)
        self.assertEqual(_decode_bounded_response(gz, "gzip", 4096), raw)
        with self.assertRaises(FetchError):
            _decode_bounded_response(gz, "gzip", 512)

        fetcher = SafeRdapAsnFetcher(
            max_response_bytes=1024,
            dns_resolver=_public_dns,
            opener_factory=lambda: _FakeOpener(  # type: ignore[arg-type]
                lambda _req, _t: _FakeHttpResponse(
                    json.dumps({"data": "x" * 2000}).encode("utf-8"),
                    final_url="https://rdap.org/domain/example.com",
                )
            ),
        )
        with self.assertRaises(FetchError):
            fetcher.get_json_with_meta("https://rdap.org/domain/example.com")

    def test_graceful_403_404_and_429_handling_without_bypass(self) -> None:
        def _err_opener(code: int, hdrs: Dict[str, str] | None = None) -> _FakeOpener:
            def _open(req: urllib.request.Request, _t: float) -> Any:
                raise urllib.error.HTTPError(
                    req.full_url, code, "err", hdrs or {}, None  # type: ignore[arg-type]
                )

            return _FakeOpener(_open)

        f403 = SafeRdapAsnFetcher(
            dns_resolver=_public_dns,
            opener_factory=lambda: _err_opener(403),  # type: ignore[arg-type]
        )
        with self.assertRaises(EndpointBlockedError):
            f403.get_json("https://rdap.org/domain/example.com")

        f404 = SafeRdapAsnFetcher(
            dns_resolver=_public_dns,
            opener_factory=lambda: _err_opener(404),  # type: ignore[arg-type]
        )
        with self.assertRaises(HttpNotFoundError):
            f404.get_json("https://rdap.org/domain/example.com")

        sleeps: list[float] = []
        f429 = SafeRdapAsnFetcher(
            max_retries=1,
            dns_resolver=_public_dns,
            sleep_fn=sleeps.append,
            clock_fn=lambda: 100.0,
            opener_factory=lambda: _err_opener(429, {"Retry-After": "1"}),  # type: ignore[arg-type]
        )
        with self.assertRaises(RateLimitError):
            f429.get_json("https://stat.ripe.net/data/network-info/data.json?resource=1.1.1.1")
        self.assertIn(1.0, sleeps)


if __name__ == "__main__":
    unittest.main()
