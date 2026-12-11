"""Unit tests for MCP stdio/HTTP server, CLI, and Apify schema contracts."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

from src.engine import RdapAsnRadarEngine
from src.main import run_cli
from src.mcp_server import RdapAsnRadarMcpServer, make_mcp_http_server
from tests.test_engine_and_scoring import _StubFetcher, _build_default_routes, _fixed_now

PACKAGE_ROOT = Path(__file__).resolve().parent.parent


class McpCliAndSchemaTests(unittest.TestCase):
    def _stub_engine(self) -> RdapAsnRadarEngine:
        return RdapAsnRadarEngine(
            fetcher=_StubFetcher(_build_default_routes()),  # type: ignore[arg-type]
            now_fn=_fixed_now,
        )

    def test_mcp_stdio_protocol_and_all_tools(self) -> None:
        server = RdapAsnRadarMcpServer(engine=self._stub_engine())
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "resources/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": {"uri": "rdap-radar://pricing"},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "analyze_rdap_asn_targets",
                    "arguments": {"targets": ["example.com", "cloudflare.com", "1.1.1.1"]},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "inspect_domain_kyb_trust",
                    "arguments": {"domain": "cloudflare.com"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "inspect_ip_or_asn_rpki",
                    "arguments": {"target": "1.1.1.1"},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "get_rdap_asn_brief",
                    "arguments": {"targets": ["example.com", "1.1.1.1"]},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {"name": "list_rdap_asn_sources", "arguments": {}},
            },
        ]
        stdin = io.StringIO("\n".join(json.dumps(r) for r in requests) + "\n")
        stdout = io.StringIO()
        server.serve_stdio(stdin=stdin, stdout=stdout)

        responses = [json.loads(line) for line in stdout.getvalue().strip().splitlines()]
        self.assertEqual(len(responses), 9)
        self.assertEqual(
            responses[0]["result"]["serverInfo"]["name"],
            "rdap-asn-bgp-whois-radar-mcp",
        )
        tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
        self.assertEqual(
            tool_names,
            [
                "analyze_rdap_asn_targets",
                "inspect_domain_kyb_trust",
                "inspect_ip_or_asn_rpki",
                "get_rdap_asn_brief",
                "list_rdap_asn_sources",
            ],
        )

        pricing = json.loads(responses[3]["result"]["contents"][0]["text"])
        self.assertEqual(pricing["pricingModel"], "PAY_PER_EVENT")

        analyzed = responses[4]["result"]["structuredContent"]
        self.assertEqual(analyzed["total_returned"], 3)

        domain_res = responses[5]["result"]["structuredContent"]
        self.assertEqual(domain_res["profiles"][0]["target"], "cloudflare.com")

        ip_res = responses[6]["result"]["structuredContent"]
        self.assertEqual(ip_res["profiles"][0]["asn_label"], "AS13335")

        brief_text = responses[7]["result"]["content"][0]["text"]
        self.assertIn("RDAP_ASN_BRIEF.md", brief_text)

        catalog = responses[8]["result"]["structuredContent"]
        self.assertEqual(len(catalog["official_apis"]), 3)
        self.assertEqual(
            sorted(catalog["ssrf_allowlist"].keys()),
            [
                "dns.google",
                "rdap.apnic.net",
                "rdap.arin.net",
                "rdap.org",
                "rdap.ripe.net",
                "rdap.verisign.com",
                "stat.ripe.net",
            ],
        )

    def test_mcp_http_server_health_and_rpc(self) -> None:
        httpd = make_mcp_http_server(host="127.0.0.1", port=0, engine=self._stub_engine())
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")
                self.assertEqual(
                    health["server"], "rdap-asn-bgp-whois-radar-mcp"
                )

            payload = json.dumps(
                {"jsonrpc": "2.0", "id": 11, "method": "tools/list", "params": {}}
            ).encode("utf-8")
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/mcp",
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                rpc = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(len(rpc["result"]["tools"]), 5)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_cli_exports_json_and_markdown(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_json = Path(tmpdir) / "rdap_asn.json"
            out_md = Path(tmpdir) / "RDAP_ASN_BRIEF.md"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = run_cli(
                    [
                        "--targets",
                        "example.com,cloudflare.com,1.1.1.1",
                        "--output-json",
                        str(out_json),
                        "--output-md",
                        str(out_md),
                        "--format",
                        "markdown",
                    ],
                    engine=self._stub_engine(),
                )
            self.assertEqual(rc, 0)
            self.assertTrue(out_json.is_file())
            self.assertTrue(out_md.is_file())
            parsed = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed["total_returned"], 3)
            self.assertIn("RDAP_ASN_BRIEF.md", out_md.read_text(encoding="utf-8"))

    def test_actor_and_packaging_schemas_valid(self) -> None:
        dataset_schema = json.loads(
            (PACKAGE_ROOT / ".actor" / "dataset_schema.json").read_text(encoding="utf-8")
        )
        self.assertEqual(dataset_schema["fields"], {})

        ppe = json.loads(
            (PACKAGE_ROOT / ".actor" / "pay_per_event_plan.json").read_text(encoding="utf-8")
        )
        self.assertEqual(ppe["pricingModel"], "PAY_PER_EVENT")
        self.assertEqual(len(ppe["events"]), 3)

        glama = json.loads((PACKAGE_ROOT / "glama.json").read_text(encoding="utf-8"))
        self.assertEqual(glama["maintainers"], ["allengoldon"])

        pyproject = (PACKAGE_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('rdap-asn-bgp-whois-radar-mcp = "src.main:main"', pyproject)


if __name__ == "__main__":
    unittest.main()
