"""Hosted HTTP and JSON-RPC 2.0 stdio MCP Server for RDAP + RIPEstat ASN/RPKI & DNS Radar."""

from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, IO, List, Mapping, Optional

from src import __version__
from src.billing import get_pricing_plan_dict
from src.engine import RdapAsnRadarEngine
from src.models import RadarConfig
from src.sources import get_supported_sources_catalog

MCP_PROTOCOL_VERSION: str = "2024-11-05"
PACKAGE_ROOT: Path = Path(__file__).resolve().parent.parent


def _load_pricing_plan() -> Dict[str, Any]:
    plan_path = PACKAGE_ROOT / ".actor" / "pay_per_event_plan.json"
    if plan_path.is_file():
        return json.loads(plan_path.read_text(encoding="utf-8"))
    return get_pricing_plan_dict()


TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "analyze_rdap_asn_targets",
        "description": (
            "Query strictly official unauthenticated IANA/RIR RDAP (rdap.org, Verisign, ARIN, "
            "RIPE, APNIC), RIPEstat (network-info, rpki-validation, announced-prefixes, as-overview), "
            "and Google Public DNS (dns.google/resolve) with DNS-pinned HTTPS SSRF protection and "
            "Zero-PII scrubbing. Computes Registration Age, Expiry Countdown, EPP locks, DNSSEC/RPKI "
            "state, ASN holder & prefix announcements, and Brand/KYB Domain Trust Score (0-100)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "targets": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Public domains, public IPs, or ASNs (e.g., ['example.com', 'cloudflare.com', '1.1.1.1']).",
                },
                "include_dns_resolution": {"type": "boolean", "default": True},
                "include_rpki_and_prefixes": {"type": "boolean", "default": True},
                "expiry_warning_days": {"type": "integer", "default": 30},
                "min_trust_score": {"type": "number", "default": 0.0},
                "require_dnssec": {"type": "boolean", "default": False},
                "require_rpki_valid": {"type": "boolean", "default": False},
                "sort_by": {
                    "type": "string",
                    "default": "trust_score_desc",
                    "description": "trust_score_desc, registration_age_desc, expiry_countdown_asc, or announced_prefixes_desc.",
                },
                "max_results": {"type": "integer", "default": 25},
                "max_budget_usd": {"type": "number"},
            },
        },
    },
    {
        "name": "inspect_domain_kyb_trust",
        "description": (
            "Inspect a single public domain's RDAP registration age, expiry countdown, registrar "
            "IANA ID, EPP transfer/delete/update locks, DNSSEC validation, SPF/DMARC posture, "
            "primary IP ASN holder, RPKI ROA validation, and 0-100 Brand/KYB Domain Trust Score."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "domain": {
                    "type": "string",
                    "description": "Public domain name (e.g., 'cloudflare.com').",
                },
                "include_dns_resolution": {"type": "boolean", "default": True},
                "include_rpki_and_prefixes": {"type": "boolean", "default": True},
                "max_budget_usd": {"type": "number"},
            },
            "required": ["domain"],
        },
    },
    {
        "name": "inspect_ip_or_asn_rpki",
        "description": (
            "Inspect a public IP address or ASN via official RIR RDAP and RIPEstat network-info, "
            "rpki-validation, as-overview, and announced-prefixes APIs."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Public IPv4/IPv6 address (e.g., '1.1.1.1') or ASN (e.g., 'AS13335').",
                },
                "max_budget_usd": {"type": "number"},
            },
            "required": ["target"],
        },
    },
    {
        "name": "get_rdap_asn_brief",
        "description": (
            "Generate RDAP_ASN_BRIEF.md executive Markdown report ranking targets by Brand/KYB "
            "Domain & Network Trust Score (0-100) with BGP prefix & RPKI validation tables."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "targets": {"type": "array", "items": {"type": "string"}},
                "include_dns_resolution": {"type": "boolean", "default": True},
                "include_rpki_and_prefixes": {"type": "boolean", "default": True},
                "sort_by": {"type": "string", "default": "trust_score_desc"},
                "max_results": {"type": "integer", "default": 20},
            },
        },
    },
    {
        "name": "list_rdap_asn_sources",
        "description": (
            "List official IANA/RIR RDAP, RIPEstat, and Google Public DNS endpoints, DNS-pinned "
            "HTTPS SSRF allowlist rules, Zero-PII scrubbing policy, 0-100 KYB trust pillars, and "
            "Apify PPE rates."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
]


RESOURCE_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "uri": "rdap-radar://sources",
        "name": "Official RDAP, RIPEstat & Google DNS Endpoints",
        "description": "Allowlisted endpoints, DNS-pinned SSRF controls, Zero-PII controls, and scoring pillars.",
        "mimeType": "application/json",
    },
    {
        "uri": "rdap-radar://pricing",
        "name": "Pay-Per-Event Pricing Plan",
        "description": "Apify Pay-Per-Event (PPE) event definitions and USD rates.",
        "mimeType": "application/json",
    },
]


class RdapAsnRadarMcpServer:
    """Stateless JSON-RPC 2.0 MCP Server wrapping RdapAsnRadarEngine (stdio + HTTP)."""

    def __init__(self, engine: Optional[RdapAsnRadarEngine] = None) -> None:
        self._engine = engine or RdapAsnRadarEngine()

    def handle_request(self, request: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
        if not isinstance(request, Mapping):
            return self._error(None, -32600, "Invalid Request: expected JSON object.")

        req_id = request.get("id")
        method = request.get("method")
        params = request.get("params") if isinstance(request.get("params"), Mapping) else {}

        if not isinstance(method, str) or not method:
            return self._error(req_id, -32600, "Invalid Request: missing method.")

        if method.startswith("notifications/"):
            return None

        if method == "initialize":
            return self._result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {"listChanged": False},
                        "resources": {"subscribe": False, "listChanged": False},
                    },
                    "serverInfo": {
                        "name": "rdap-asn-bgp-whois-radar-mcp",
                        "version": __version__,
                    },
                },
            )

        if method == "ping":
            return self._result(req_id, {})

        if method == "tools/list":
            return self._result(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            return self._handle_tool_call(req_id, params)

        if method == "resources/list":
            return self._result(req_id, {"resources": RESOURCE_DEFINITIONS})

        if method == "resources/read":
            return self._handle_resource_read(req_id, params)

        return self._error(req_id, -32601, f"Method not found: {method}")

    def _handle_tool_call(
        self, req_id: Any, params: Mapping[str, Any]
    ) -> Dict[str, Any]:
        tool_name = str(params.get("name") or "").strip()
        arguments = params.get("arguments")
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, Mapping):
            return self._error(req_id, -32602, "Tool arguments must be a JSON object.")

        env_ua = os.environ.get("RDAP_ASN_RADAR_USER_AGENT")

        if tool_name == "list_rdap_asn_sources":
            return self._tool_ok(req_id, get_supported_sources_catalog())

        if tool_name == "analyze_rdap_asn_targets":
            config = RadarConfig.from_input(arguments, env_user_agent=env_ua)
            result = self._engine.run(config)
            return self._tool_ok(req_id, result.to_summary_dict())

        if tool_name == "inspect_domain_kyb_trust":
            domain = str(arguments.get("domain") or "").strip()
            if not domain:
                return self._error(req_id, -32602, "Missing required argument: domain.")
            merged = dict(arguments)
            merged["targets"] = [domain]
            merged["max_results"] = 1
            config = RadarConfig.from_input(merged, env_user_agent=env_ua)
            result = self._engine.run(config)
            return self._tool_ok(req_id, result.to_summary_dict())

        if tool_name == "inspect_ip_or_asn_rpki":
            target = str(arguments.get("target") or "").strip()
            if not target:
                return self._error(req_id, -32602, "Missing required argument: target.")
            merged = dict(arguments)
            merged["targets"] = [target]
            merged["include_dns_resolution"] = False
            merged["include_rpki_and_prefixes"] = True
            merged["max_results"] = 1
            config = RadarConfig.from_input(merged, env_user_agent=env_ua)
            result = self._engine.run(config)
            return self._tool_ok(req_id, result.to_summary_dict())

        if tool_name == "get_rdap_asn_brief":
            config = RadarConfig.from_input(arguments, env_user_agent=env_ua)
            result = self._engine.run(config)
            return self._result(
                req_id,
                {
                    "content": [{"type": "text", "text": result.markdown_brief}],
                    "structuredContent": {
                        "run_timestamp": result.run_timestamp,
                        "total_returned": result.total_returned,
                        "billing": result.billing,
                        "markdown_brief": result.markdown_brief,
                    },
                    "isError": False,
                },
            )

        return self._error(req_id, -32602, f"Unknown tool: {tool_name}")

    def _tool_ok(self, req_id: Any, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._result(
            req_id,
            {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps(payload, indent=2, ensure_ascii=True),
                    }
                ],
                "structuredContent": payload,
                "isError": False,
            },
        )

    def _handle_resource_read(
        self, req_id: Any, params: Mapping[str, Any]
    ) -> Dict[str, Any]:
        uri = str(params.get("uri") or "").strip()
        if uri == "rdap-radar://sources":
            text = json.dumps(
                get_supported_sources_catalog(), indent=2, ensure_ascii=True
            )
            return self._result(
                req_id,
                {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]},
            )
        if uri == "rdap-radar://pricing":
            text = json.dumps(_load_pricing_plan(), indent=2, ensure_ascii=True)
            return self._result(
                req_id,
                {"contents": [{"uri": uri, "mimeType": "application/json", "text": text}]},
            )
        return self._error(req_id, -32602, f"Unknown resource URI: {uri}")

    def serve_stdio(
        self,
        stdin: Optional[IO[str]] = None,
        stdout: Optional[IO[str]] = None,
    ) -> None:
        in_stream = stdin or sys.stdin
        out_stream = stdout or sys.stdout

        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = self._error(None, -32700, f"Parse error: {exc}")
                out_stream.write(json.dumps(resp, ensure_ascii=True) + "\n")
                out_stream.flush()
                continue

            response = self.handle_request(request)
            if response is not None:
                out_stream.write(json.dumps(response, ensure_ascii=True) + "\n")
                out_stream.flush()

    @staticmethod
    def _result(req_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": req_id, "result": result}

    @staticmethod
    def _error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": code, "message": message},
        }


def make_mcp_http_server(
    host: str = "127.0.0.1",
    port: int = 8080,
    engine: Optional[RdapAsnRadarEngine] = None,
) -> ThreadingHTTPServer:
    """Create a Hosted/Streamable JSON-RPC 2.0 HTTP server wrapping RdapAsnRadarMcpServer."""
    mcp = RdapAsnRadarMcpServer(engine=engine)

    class _McpHttpHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: Any) -> None:
            body = json.dumps(payload, ensure_ascii=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            if self.path in ("/", "/health", "/healthz"):
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "server": "rdap-asn-bgp-whois-radar-mcp",
                        "version": __version__,
                        "mcp_endpoint": "/mcp",
                    },
                )
                return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            if self.path not in ("/mcp", "/"):
                self._send_json(404, {"error": "Not found"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "Invalid Content-Length"})
                return
            if length <= 0 or length > 1_048_576:
                self._send_json(400, {"error": "Invalid request body size"})
                return
            raw = self.rfile.read(length)
            try:
                req_obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"Parse error: {exc}"},
                    },
                )
                return
            resp = mcp.handle_request(req_obj)
            if resp is None:
                self.send_response(204)
                self.end_headers()
                return
            self._send_json(200, resp)

    return ThreadingHTTPServer((host, port), _McpHttpHandler)


def run_mcp_stdio(engine: Optional[RdapAsnRadarEngine] = None) -> int:
    server = RdapAsnRadarMcpServer(engine=engine)
    server.serve_stdio()
    return 0


def run_mcp_http(
    host: str = "127.0.0.1",
    port: int = 8080,
    engine: Optional[RdapAsnRadarEngine] = None,
) -> int:
    httpd = make_mcp_http_server(host=host, port=port, engine=engine)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
