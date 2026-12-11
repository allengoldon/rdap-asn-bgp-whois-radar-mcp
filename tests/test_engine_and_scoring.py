"""Offline unit tests for RDAP/RIPEstat/DoH engine, Zero-PII scrubbing, SSRF guards, and KYB scoring."""

from __future__ import annotations

import json
import unittest
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict

from src.engine import RdapAsnRadarEngine
from src.fetcher import HttpNotFoundError, SSRFBlockedError
from src.models import RadarConfig


@dataclass
class _StubResult:
    status: int
    data: Any
    final_url: str
    raw_bytes_len: int = 512


class _StubFetcher:
    def __init__(self, routes: Dict[str, Any]) -> None:
        self._routes = routes

    def get_json_with_meta(self, url: str) -> _StubResult:
        if url not in self._routes:
            raise HttpNotFoundError(f"404 for {url}")
        entry = self._routes[url]
        if isinstance(entry, Exception):
            raise entry
        final_url, data = entry
        return _StubResult(status=200, data=data, final_url=final_url)


def _fixed_now() -> datetime:
    return datetime(2026, 12, 11, 4, 0, 0, tzinfo=timezone.utc)


def _build_default_routes() -> Dict[str, Any]:
    return {
        "https://rdap.org/domain/example.com": (
            "https://rdap.verisign.com/com/v1/domain/example.com",
            {
                "ldhName": "EXAMPLE.COM",
                "handle": "2336799_DOMAIN_COM-VRSN",
                "status": [
                    "client delete prohibited",
                    "client transfer prohibited",
                    "client update prohibited",
                ],
                "events": [
                    {"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                    {"eventAction": "expiration", "eventDate": "2027-08-13T04:00:00Z"},
                    {"eventAction": "last changed", "eventDate": "2026-08-14T08:01:43Z"},
                ],
                "secureDNS": {
                    "delegationSigned": True,
                    "dsData": [{"keyTag": 2371, "algorithm": 13}],
                },
                "nameservers": [
                    {"ldhName": "ELLIOTT.NS.CLOUDFLARE.COM"},
                    {"ldhName": "HERA.NS.CLOUDFLARE.COM"},
                ],
                "entities": [
                    {
                        "roles": ["registrar"],
                        "handle": "376",
                        "publicIds": [{"type": "IANA Registrar ID", "identifier": "376"}],
                        "vcardArray": [
                            "vcard",
                            [["fn", {}, "text", "RESERVED-IANA"]],
                        ],
                    },
                    {
                        "roles": ["registrant"],
                        "vcardArray": [
                            "vcard",
                            [
                                ["kind", {}, "text", "individual"],
                                ["fn", {}, "text", "Johnathan PrivateOwner"],
                                ["email", {}, "text", "john.private@personal-mail.test"],
                                ["tel", {}, "uri", "tel:+1-555-867-5309"],
                                ["adr", {}, "text", ["", "", "742 Evergreen Terrace", "Springfield"]],
                            ],
                        ],
                    },
                ],
                "remarks": [
                    {"description": ["Contact abuse@example.test or +1-555-867-5309"]}
                ],
            },
        ),
        "https://dns.google/resolve?name=example.com&type=A": (
            "https://dns.google/resolve?name=example.com&type=A",
            {
                "Status": 0,
                "AD": True,
                "Answer": [{"type": 1, "data": "104.20.23.154"}],
            },
        ),
        "https://dns.google/resolve?name=example.com&type=NS": (
            "https://dns.google/resolve?name=example.com&type=NS",
            {
                "Status": 0,
                "AD": True,
                "Answer": [
                    {"type": 2, "data": "elliott.ns.cloudflare.com."},
                    {"type": 2, "data": "hera.ns.cloudflare.com."},
                ],
            },
        ),
        "https://dns.google/resolve?name=example.com&type=MX": (
            "https://dns.google/resolve?name=example.com&type=MX",
            {"Status": 0, "AD": True, "Answer": [{"type": 15, "data": "0 ."}]},
        ),
        "https://dns.google/resolve?name=example.com&type=TXT": (
            "https://dns.google/resolve?name=example.com&type=TXT",
            {"Status": 0, "AD": True, "Answer": [{"type": 16, "data": "v=spf1 -all"}]},
        ),
        "https://dns.google/resolve?name=_dmarc.example.com&type=TXT": (
            "https://dns.google/resolve?name=_dmarc.example.com&type=TXT",
            {"Status": 0, "AD": True, "Answer": [{"type": 16, "data": "v=DMARC1; p=reject"}]},
        ),
        "https://rdap.org/domain/cloudflare.com": (
            "https://rdap.verisign.com/com/v1/domain/cloudflare.com",
            {
                "ldhName": "CLOUDFLARE.COM",
                "handle": "1542998887_DOMAIN_COM-VRSN",
                "status": [
                    "client delete prohibited",
                    "client transfer prohibited",
                    "server transfer prohibited",
                ],
                "events": [
                    {"eventAction": "registration", "eventDate": "2009-02-17T22:07:54Z"},
                    {"eventAction": "expiration", "eventDate": "2033-02-17T22:07:54Z"},
                ],
                "secureDNS": {
                    "delegationSigned": True,
                    "dsData": [{"keyTag": 2371}],
                },
                "nameservers": [
                    {"ldhName": "NS3.CLOUDFLARE.COM"},
                    {"ldhName": "NS4.CLOUDFLARE.COM"},
                ],
                "entities": [
                    {
                        "roles": ["registrar"],
                        "publicIds": [{"type": "IANA Registrar ID", "identifier": "1910"}],
                        "vcardArray": [
                            "vcard",
                            [["fn", {}, "text", "Cloudflare, Inc."]],
                        ],
                    }
                ],
            },
        ),
        "https://dns.google/resolve?name=cloudflare.com&type=A": (
            "https://dns.google/resolve?name=cloudflare.com&type=A",
            {
                "Status": 0,
                "AD": True,
                "Answer": [{"type": 1, "data": "104.16.132.229"}],
            },
        ),
        "https://dns.google/resolve?name=cloudflare.com&type=NS": (
            "https://dns.google/resolve?name=cloudflare.com&type=NS",
            {
                "Status": 0,
                "AD": True,
                "Answer": [
                    {"type": 2, "data": "ns3.cloudflare.com."},
                    {"type": 2, "data": "ns4.cloudflare.com."},
                ],
            },
        ),
        "https://dns.google/resolve?name=cloudflare.com&type=MX": (
            "https://dns.google/resolve?name=cloudflare.com&type=MX",
            {"Status": 0, "AD": True, "Answer": [{"type": 15, "data": "10 mx1.cloudflare.com."}]},
        ),
        "https://dns.google/resolve?name=cloudflare.com&type=TXT": (
            "https://dns.google/resolve?name=cloudflare.com&type=TXT",
            {"Status": 0, "AD": True, "Answer": [{"type": 16, "data": "v=spf1 include:_spf.mx.cloudflare.net ~all"}]},
        ),
        "https://dns.google/resolve?name=_dmarc.cloudflare.com&type=TXT": (
            "https://dns.google/resolve?name=_dmarc.cloudflare.com&type=TXT",
            {"Status": 0, "AD": True, "Answer": [{"type": 16, "data": "v=DMARC1; p=reject"}]},
        ),
        "https://rdap.org/ip/1.1.1.1": (
            "https://rdap.apnic.net/ip/1.1.1.1",
            {
                "handle": "1.1.1.0 - 1.1.1.255",
                "name": "APNIC-LABS",
                "country": "AU",
                "status": ["active"],
                "events": [
                    {"eventAction": "registration", "eventDate": "2011-08-10T23:12:35Z"},
                    {"eventAction": "last changed", "eventDate": "2023-04-26T22:57:58Z"},
                ],
                "entities": [
                    {
                        "roles": ["technical"],
                        "vcardArray": [
                            "vcard",
                            [
                                ["kind", {}, "text", "individual"],
                                ["fn", {}, "text", "Alice TechContact"],
                                ["email", {}, "text", "alice.person@apnic.test"],
                            ],
                        ],
                    }
                ],
            },
        ),
        "https://stat.ripe.net/data/network-info/data.json?resource=104.20.23.154": (
            "https://stat.ripe.net/data/network-info/data.json?resource=104.20.23.154",
            {"data": {"asns": ["13335"], "prefix": "104.20.0.0/16"}},
        ),
        "https://stat.ripe.net/data/network-info/data.json?resource=104.16.132.229": (
            "https://stat.ripe.net/data/network-info/data.json?resource=104.16.132.229",
            {"data": {"asns": ["13335"], "prefix": "104.16.0.0/16"}},
        ),
        "https://stat.ripe.net/data/network-info/data.json?resource=1.1.1.1": (
            "https://stat.ripe.net/data/network-info/data.json?resource=1.1.1.1",
            {"data": {"asns": ["13335"], "prefix": "1.1.1.0/24"}},
        ),
        "https://stat.ripe.net/data/rpki-validation/data.json?resource=13335&prefix=104.20.0.0%2F16": (
            "https://stat.ripe.net/data/rpki-validation/data.json?resource=13335&prefix=104.20.0.0%2F16",
            {"data": {"status": "valid", "validating_roas": [{"max_length": 24}], "validator": "riswhois"}},
        ),
        "https://stat.ripe.net/data/rpki-validation/data.json?resource=13335&prefix=104.16.0.0%2F16": (
            "https://stat.ripe.net/data/rpki-validation/data.json?resource=13335&prefix=104.16.0.0%2F16",
            {"data": {"status": "valid", "validating_roas": [{"max_length": 24}], "validator": "riswhois"}},
        ),
        "https://stat.ripe.net/data/rpki-validation/data.json?resource=13335&prefix=1.1.1.0%2F24": (
            "https://stat.ripe.net/data/rpki-validation/data.json?resource=13335&prefix=1.1.1.0%2F24",
            {"data": {"status": "valid", "validating_roas": [{"max_length": 24}], "validator": "riswhois"}},
        ),
        "https://stat.ripe.net/data/as-overview/data.json?resource=AS13335": (
            "https://stat.ripe.net/data/as-overview/data.json?resource=AS13335",
            {
                "data": {
                    "holder": "CLOUDFLARENET - Cloudflare, Inc.",
                    "block": {"desc": "Assigned by ARIN"},
                }
            },
        ),
        "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS13335": (
            "https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS13335",
            {
                "data": {
                    "prefixes": [
                        {"prefix": "1.1.1.0/24"},
                        {"prefix": "104.16.0.0/16"},
                        {"prefix": "2606:4700::/32"},
                    ]
                }
            },
        ),
    }


class EngineAndScoringTests(unittest.TestCase):
    def test_full_pipeline_zero_pii_and_scoring(self) -> None:
        engine = RdapAsnRadarEngine(
            fetcher=_StubFetcher(_build_default_routes()),  # type: ignore[arg-type]
            now_fn=_fixed_now,
        )
        config = RadarConfig.from_input({"targets": ["example.com", "cloudflare.com", "1.1.1.1"]})
        result = engine.run(config)

        self.assertEqual(result.total_raw_scanned, 3)
        self.assertEqual(result.total_returned, 3)
        self.assertEqual(result.blocked_targets, [])

        by_target = {p.target: p for p in result.profiles}
        ex = by_target["example.com"]
        self.assertEqual(ex.registrar_name, "RESERVED-IANA")
        self.assertEqual(ex.registrar_iana_id, "376")
        self.assertTrue(ex.transfer_lock_active)
        self.assertTrue(ex.delete_lock_active)
        self.assertTrue(ex.update_lock_active)
        self.assertEqual(ex.dnssec_state, "SIGNED_VALIDATED")
        self.assertEqual(ex.rpki_status, "valid")
        self.assertEqual(ex.asn_label, "AS13335")
        self.assertGreater(ex.registration_age_years or 0.0, 30.0)
        self.assertGreater(ex.expiry_countdown_days or 0, 200)
        self.assertEqual(ex.expiry_status, "HEALTHY")
        self.assertGreaterEqual(ex.trust_score, 85.0)
        self.assertEqual(ex.trust_tier, "TIER_1_TRUSTED")

        # Strict Zero-PII check across JSON & Markdown
        serialized = json.dumps(result.to_summary_dict()) + "\n" + result.markdown_brief
        for pii_leak in (
            "Johnathan PrivateOwner",
            "john.private@personal-mail.test",
            "555-867-5309",
            "742 Evergreen Terrace",
            "Alice TechContact",
            "alice.person@apnic.test",
        ):
            self.assertNotIn(pii_leak, serialized)

        self.assertIn("RDAP_ASN_BRIEF.md", result.markdown_brief)
        self.assertIn("AS13335", result.markdown_brief)

    def test_blocks_non_public_targets_and_rebound_private_ips(self) -> None:
        routes = _build_default_routes()
        routes["https://rdap.org/domain/rebind.example"] = (
            "https://rdap.verisign.com/com/v1/domain/rebind.example",
            {"ldhName": "REBIND.EXAMPLE", "status": ["ok"], "events": []},
        )
        routes["https://dns.google/resolve?name=rebind.example&type=A"] = (
            "https://dns.google/resolve?name=rebind.example&type=A",
            {"Status": 0, "AD": False, "Answer": [{"type": 1, "data": "169.254.169.254"}]},
        )
        engine = RdapAsnRadarEngine(
            fetcher=_StubFetcher(routes),  # type: ignore[arg-type]
            now_fn=_fixed_now,
        )
        config = RadarConfig.from_input(
            {
                "targets": [
                    "127.0.0.1",
                    "169.254.169.254",
                    "10.0.0.1",
                    "localhost",
                    "internal.corp",
                    "AS64512",
                    "rebind.example",
                    "1.1.1.1",
                ]
            }
        )
        result = engine.run(config)
        self.assertEqual(len(result.blocked_targets), 6)
        self.assertEqual(result.total_returned, 2)
        by_target = {p.target: p for p in result.profiles}
        self.assertEqual(by_target["rebind.example"].primary_ip, "")
        self.assertIn("169.254.169.254", by_target["rebind.example"].notes[0])

    def test_graceful_handling_of_off_allowlist_rdap_redirect(self) -> None:
        routes = _build_default_routes()
        routes["https://rdap.org/ip/200.0.0.1"] = SSRFBlockedError(
            "Host 'rdap.lacnic.net' is not in allowlist"
        )
        engine = RdapAsnRadarEngine(
            fetcher=_StubFetcher(routes),  # type: ignore[arg-type]
            now_fn=_fixed_now,
        )
        result = engine.run(RadarConfig.from_input({"targets": ["200.0.0.1"]}))
        self.assertEqual(result.total_returned, 1)
        self.assertEqual(result.feeds_status["rdap_ip_200.0.0.1"]["status"], "ssrf_blocked")


if __name__ == "__main__":
    unittest.main()
