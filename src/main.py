"""Apify Actor and local CLI / MCP entrypoint for Official RDAP + RIPEstat ASN/RPKI & DNS Radar."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence

from src.engine import RdapAsnRadarEngine
from src.mcp_server import run_mcp_http, run_mcp_stdio
from src.models import DEFAULT_TARGETS, SUPPORTED_SORT_MODES, RadarConfig


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rdap-asn-bgp-whois-radar-mcp",
        description=(
            "Query strictly official unauthenticated IANA/RIR RDAP, RIPEstat ASN/RPKI & "
            "announced-prefixes, and Google Public DNS JSON APIs to compute Registration Age, "
            "Expiry Countdown, EPP Status, DNSSEC/RPKI State, Brand/KYB Domain Trust Score (0-100), "
            "and RDAP_ASN_BRIEF.md."
        ),
    )
    parser.add_argument(
        "--targets",
        type=str,
        default=",".join(DEFAULT_TARGETS),
        help="Comma-separated public domains, public IPs, or ASNs (e.g. 'example.com,cloudflare.com,1.1.1.1').",
    )
    parser.add_argument(
        "--skip-dns",
        action="store_true",
        help="Skip Google Public DNS resolution and email auth checks.",
    )
    parser.add_argument(
        "--skip-rpki",
        action="store_true",
        help="Skip RIPEstat ASN, RPKI, and announced-prefixes queries.",
    )
    parser.add_argument(
        "--expiry-warning-days",
        type=int,
        default=30,
        help="Expiry warning threshold in days (7-180).",
    )
    parser.add_argument(
        "--min-trust-score",
        type=float,
        default=0.0,
        help="Minimum Brand/KYB Trust Score filter (0-100).",
    )
    parser.add_argument(
        "--require-dnssec",
        action="store_true",
        help="Filter to DNSSEC-signed domains only.",
    )
    parser.add_argument(
        "--require-rpki-valid",
        action="store_true",
        help="Filter to RPKI-valid targets only.",
    )
    parser.add_argument(
        "--sort-by",
        choices=SUPPORTED_SORT_MODES,
        default="trust_score_desc",
        help="Ranking sort order.",
    )
    parser.add_argument(
        "--max-results",
        type=int,
        default=25,
        help="Maximum normalized profiles emitted (1-50).",
    )
    parser.add_argument(
        "--user-agent",
        type=str,
        default="",
        help="Optional descriptive User-Agent header.",
    )
    parser.add_argument(
        "--max-budget-usd",
        type=float,
        default=None,
        help="Optional finite PPE budget cap in USD.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="Stdout format for local CLI execution.",
    )
    parser.add_argument(
        "--output-json",
        type=str,
        default=None,
        help="Optional file path to write the full JSON report.",
    )
    parser.add_argument(
        "--output-md",
        type=str,
        default=None,
        help="Optional file path to write RDAP_ASN_BRIEF.md.",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        help="Run as a JSON-RPC 2.0 stdio Model Context Protocol (MCP) server.",
    )
    parser.add_argument(
        "--mcp-http",
        action="store_true",
        help="Run as a Hosted JSON-RPC 2.0 HTTP MCP server (default 127.0.0.1:8080).",
    )
    parser.add_argument(
        "--http-host",
        type=str,
        default="127.0.0.1",
        help="Bind host for --mcp-http mode.",
    )
    parser.add_argument(
        "--http-port",
        type=int,
        default=8080,
        help="Bind port for --mcp-http mode.",
    )
    return parser


def _config_from_cli_args(args: argparse.Namespace) -> RadarConfig:
    raw: Dict[str, Any] = {
        "targets": args.targets,
        "include_dns_resolution": not args.skip_dns,
        "include_rpki_and_prefixes": not args.skip_rpki,
        "expiry_warning_days": args.expiry_warning_days,
        "min_trust_score": args.min_trust_score,
        "require_dnssec": args.require_dnssec,
        "require_rpki_valid": args.require_rpki_valid,
        "sort_by": args.sort_by,
        "max_results": args.max_results,
        "user_agent": args.user_agent,
    }
    if args.max_budget_usd is not None:
        raw["max_budget_usd"] = args.max_budget_usd

    return RadarConfig.from_input(
        raw,
        env_max_charge_usd=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
        env_user_agent=os.environ.get("RDAP_ASN_RADAR_USER_AGENT"),
    )


def run_cli(
    argv: Optional[Sequence[str]] = None,
    engine: Optional[RdapAsnRadarEngine] = None,
) -> int:
    """Execute the standalone CLI, stdio MCP server, or HTTP MCP server."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.mcp:
        return run_mcp_stdio(engine=engine)
    if args.mcp_http:
        return run_mcp_http(host=args.http_host, port=args.http_port, engine=engine)

    config = _config_from_cli_args(args)
    active_engine = engine or RdapAsnRadarEngine()
    result = active_engine.run(config)
    summary = result.to_summary_dict()

    if args.output_json:
        out_json = Path(args.output_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(
            json.dumps(summary, indent=2, ensure_ascii=True) + "\n",
            encoding="utf-8",
        )

    if args.output_md:
        out_md = Path(args.output_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(result.markdown_brief, encoding="utf-8")

    if args.format == "markdown":
        sys.stdout.write(result.markdown_brief)
    else:
        sys.stdout.write(json.dumps(summary, indent=2, ensure_ascii=True) + "\n")
    sys.stdout.flush()
    return 0


async def run_apify_actor() -> None:
    """Run inside the Apify platform runtime (Batch Actor or Standby Hosted MCP)."""
    from apify import Actor  # type: ignore[import-not-found]

    async with Actor:
        if os.environ.get("APIFY_META_ORIGIN", "").strip().upper() == "STANDBY":
            standby_port = int(os.environ.get("ACTOR_STANDBY_PORT", "8080"))
            Actor.log.info(
                f"Starting Official RDAP + RIPEstat ASN/RPKI & DNS Radar Hosted MCP HTTP server on 0.0.0.0:{standby_port}"
            )
            await asyncio.to_thread(
                run_mcp_http, "0.0.0.0", standby_port, RdapAsnRadarEngine()
            )
            return

        raw_input = await Actor.get_input() or {}
        config = RadarConfig.from_input(
            raw_input,
            env_max_charge_usd=os.environ.get("ACTOR_MAX_TOTAL_CHARGE_USD"),
            env_user_agent=os.environ.get("RDAP_ASN_RADAR_USER_AGENT"),
        )
        engine = RdapAsnRadarEngine()
        result = await asyncio.to_thread(engine.run, config)

        charge_fn = getattr(Actor, "charge", None)
        if callable(charge_fn):
            for event_name, count in result.billing.get("events", {}).items():
                if count > 0:
                    try:
                        await charge_fn(event_name=event_name, count=int(count))
                    except Exception as exc:  # pragma: no cover - platform SDK fallback
                        Actor.log.warning(
                            f"PPE charge warning for {event_name} x{count}: {exc}"
                        )

        dataset_items = result.dataset_items()
        if dataset_items:
            await Actor.push_data(dataset_items)

        await Actor.set_value("OUTPUT", result.to_summary_dict())
        await Actor.set_value(
            "RDAP_ASN_BRIEF.md",
            result.markdown_brief,
            content_type="text/markdown",
        )
        Actor.log.info(
            f"Completed RDAP + ASN/RPKI Radar run: scanned={result.total_raw_scanned}, "
            f"returned={result.total_returned}, total_usd={result.billing.get('total_usd')}"
        )


def _should_use_apify_runtime(argv: Sequence[str]) -> bool:
    if argv:
        return False
    if os.environ.get("APIFY_IS_AT_HOME", "").strip().lower() in ("1", "true", "yes"):
        return True
    try:
        import apify  # noqa: F401  # type: ignore[import-not-found]
    except ImportError:
        return False
    return bool(os.environ.get("APIFY_DEFAULT_KEY_VALUE_STORE_ID"))


def main(argv: Optional[Sequence[str]] = None) -> int:
    effective_argv = list(sys.argv[1:] if argv is None else argv)
    if _should_use_apify_runtime(effective_argv):
        asyncio.run(run_apify_actor())
        return 0
    return run_cli(effective_argv)


if __name__ == "__main__":
    raise SystemExit(main())
