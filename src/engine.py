"""Core execution engine for Official IANA/RIR RDAP + RIPEstat ASN/RPKI & Google DNS Radar."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from src.billing import (
    EVENT_ACTOR_START,
    EVENT_RDAP_ASN_QUERY,
    EVENT_RECORD_EMITTED,
    BillingLedger,
)
from src.fetcher import (
    EndpointBlockedError,
    FetchError,
    HttpNotFoundError,
    RateLimitError,
    SSRFBlockedError,
    SafeRdapAsnFetcher,
)
from src.models import (
    DomainAsnRadarProfile,
    RadarConfig,
    classify_target,
    scrub_pii_dict,
    scrub_pii_text,
)
from src.scoring import (
    filter_and_sort_profiles,
    render_rdap_asn_brief_markdown,
    score_profile,
)
from src.sources import (
    build_google_doh_url,
    build_rdap_autnum_url,
    build_rdap_domain_url,
    build_rdap_ip_url,
    build_ripestat_announced_prefixes_url,
    build_ripestat_as_overview_url,
    build_ripestat_network_info_url,
    build_ripestat_rpki_validation_url,
    filter_public_ips,
    parse_google_doh_answers,
    parse_rdap_response,
    parse_ripestat_announced_prefixes,
    parse_ripestat_as_overview,
    parse_ripestat_network_info,
    parse_ripestat_rpki_validation,
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class RdapAsnRadarResult:
    """Complete structured output from an RdapAsnRadarEngine run."""

    run_timestamp: str
    targets_requested: List[str]
    feeds_status: Dict[str, Any]
    blocked_targets: List[Dict[str, str]]
    total_raw_scanned: int
    total_returned: int
    tier_counts: Dict[str, int]
    average_score: float
    top_target: Optional[str]
    top_score: Optional[float]
    profiles: List[DomainAsnRadarProfile]
    billing: Dict[str, Any]
    markdown_brief: str
    warnings: List[str] = field(default_factory=list)

    def dataset_items(self) -> List[Dict[str, Any]]:
        return [item.to_dict() for item in self.profiles]

    def to_summary_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "run_timestamp": self.run_timestamp,
            "targets_requested": self.targets_requested,
            "feeds_status": self.feeds_status,
            "blocked_targets": self.blocked_targets,
            "total_raw_scanned": self.total_raw_scanned,
            "total_returned": self.total_returned,
            "tier_counts": self.tier_counts,
            "average_score": self.average_score,
            "top_target": self.top_target,
            "top_score": self.top_score,
            "warnings": self.warnings,
            "billing": self.billing,
            "profiles": self.dataset_items(),
        }
        return scrub_pii_dict(payload)


class RdapAsnRadarEngine:
    """Orchestrates SSRF-safe RDAP + RIPEstat + Google DoH querying and KYB trust scoring."""

    def __init__(
        self,
        fetcher: Optional[SafeRdapAsnFetcher] = None,
        now_fn: Callable[[], datetime] = _utc_now,
    ) -> None:
        self._fetcher = fetcher
        self._now_fn = now_fn

    def _get_fetcher(self, config: RadarConfig) -> SafeRdapAsnFetcher:
        if self._fetcher is not None:
            return self._fetcher
        return SafeRdapAsnFetcher(user_agent=config.user_agent)

    def _query_json_safe(
        self,
        fetcher: SafeRdapAsnFetcher,
        ledger: BillingLedger,
        url: str,
        feed_key: str,
        feeds_status: Dict[str, Any],
        warnings: List[str],
    ) -> Tuple[Optional[Any], str]:
        if not ledger.charge(EVENT_RDAP_ASN_QUERY, 1):
            warnings.append(f"Soft budget cap reached prior to {feed_key}.")
            feeds_status[feed_key] = {"status": "budget_stopped"}
            return None, ""
        try:
            res = fetcher.get_json_with_meta(url)
            feeds_status[feed_key] = {
                "status": "ok",
                "http_status": res.status,
                "url": res.final_url or url,
                "bytes": res.raw_bytes_len,
            }
            return res.data, (res.final_url or url)
        except SSRFBlockedError as exc:
            msg = scrub_pii_text(f"{feed_key} blocked by SSRF allowlist: {exc}")
            feeds_status[feed_key] = {"status": "ssrf_blocked", "error": msg}
            warnings.append(msg)
        except EndpointBlockedError as exc:
            msg = scrub_pii_text(f"{feed_key} unavailable without bypass: {exc}")
            feeds_status[feed_key] = {"status": "blocked_no_bypass", "error": msg}
            warnings.append(msg)
        except RateLimitError as exc:
            msg = scrub_pii_text(f"{feed_key} rate limited (HTTP 429): {exc}")
            feeds_status[feed_key] = {"status": "rate_limited", "error": msg}
            warnings.append(msg)
        except HttpNotFoundError as exc:
            msg = scrub_pii_text(f"{feed_key} not found (HTTP 404): {exc}")
            feeds_status[feed_key] = {"status": "not_found", "error": msg}
            warnings.append(msg)
        except FetchError as exc:
            msg = scrub_pii_text(f"{feed_key} fetch error: {exc}")
            feeds_status[feed_key] = {"status": "error", "error": msg}
            warnings.append(msg)
        return None, ""

    def _enrich_asn_details(
        self,
        profile: DomainAsnRadarProfile,
        asn: int,
        prefix: str,
        fetcher: SafeRdapAsnFetcher,
        ledger: BillingLedger,
        feeds_status: Dict[str, Any],
        warnings: List[str],
        asn_overview_cache: Dict[int, Dict[str, str]],
        asn_prefixes_cache: Dict[int, Dict[str, Any]],
    ) -> None:
        profile.primary_asn = asn
        profile.asn_label = f"AS{asn}"
        if prefix:
            profile.announced_prefix = prefix

        if prefix and not ledger.budget_stopped:
            rpki_url = build_ripestat_rpki_validation_url(asn, prefix)
            rpki_data, _ = self._query_json_safe(
                fetcher,
                ledger,
                rpki_url,
                f"ripestat_rpki_{profile.target}",
                feeds_status,
                warnings,
            )
            if isinstance(rpki_data, dict):
                rpki_info = parse_ripestat_rpki_validation(rpki_data)
                profile.rpki_status = rpki_info["rpki_status"]
                profile.rpki_roas_count = rpki_info["rpki_roas_count"]
                profile.rpki_max_length = rpki_info["rpki_max_length"]
                profile.rpki_validator = rpki_info["rpki_validator"]
                if "ripestat_rpki" not in profile.source_feeds:
                    profile.source_feeds.append("ripestat_rpki")

        if asn not in asn_overview_cache and not ledger.budget_stopped:
            ov_url = build_ripestat_as_overview_url(asn)
            ov_data, _ = self._query_json_safe(
                fetcher,
                ledger,
                ov_url,
                f"ripestat_as_overview_AS{asn}",
                feeds_status,
                warnings,
            )
            if isinstance(ov_data, dict):
                asn_overview_cache[asn] = parse_ripestat_as_overview(ov_data)
        if asn in asn_overview_cache:
            profile.asn_holder = asn_overview_cache[asn].get("asn_holder", "")
            profile.asn_registry_block = asn_overview_cache[asn].get("asn_registry_block", "")
            if "ripestat_as_overview" not in profile.source_feeds:
                profile.source_feeds.append("ripestat_as_overview")

        if asn not in asn_prefixes_cache and not ledger.budget_stopped:
            ap_url = build_ripestat_announced_prefixes_url(asn)
            ap_data, _ = self._query_json_safe(
                fetcher,
                ledger,
                ap_url,
                f"ripestat_announced_prefixes_AS{asn}",
                feeds_status,
                warnings,
            )
            if isinstance(ap_data, dict):
                asn_prefixes_cache[asn] = parse_ripestat_announced_prefixes(
                    ap_data, preferred_prefix=prefix
                )
        if asn in asn_prefixes_cache:
            ap_info = asn_prefixes_cache[asn]
            profile.asn_total_announced_prefixes = ap_info["total"]
            profile.asn_ipv4_prefixes_count = ap_info["ipv4_count"]
            profile.asn_ipv6_prefixes_count = ap_info["ipv6_count"]
            profile.sample_announced_prefixes = list(ap_info["sample"])
            if "ripestat_announced_prefixes" not in profile.source_feeds:
                profile.source_feeds.append("ripestat_announced_prefixes")

        if not profile.asn_country and profile.org_country:
            profile.asn_country = profile.org_country

    def _evaluate_domain(
        self,
        domain: str,
        config: RadarConfig,
        fetcher: SafeRdapAsnFetcher,
        ledger: BillingLedger,
        feeds_status: Dict[str, Any],
        warnings: List[str],
        asn_overview_cache: Dict[int, Dict[str, str]],
        asn_prefixes_cache: Dict[int, Dict[str, Any]],
    ) -> DomainAsnRadarProfile:
        profile = DomainAsnRadarProfile(target=domain, target_type="domain")

        # 1. RDAP Domain Lookup
        rdap_url = build_rdap_domain_url(domain)
        rdap_data, rdap_final = self._query_json_safe(
            fetcher, ledger, rdap_url, f"rdap_domain_{domain}", feeds_status, warnings
        )
        if isinstance(rdap_data, dict):
            parsed = parse_rdap_response(rdap_data, "domain", rdap_final)
            profile.rdap_authority_host = parsed["rdap_authority_host"]
            profile.rdap_handle = parsed["rdap_handle"]
            profile.registrar_name = parsed["registrar_name"]
            profile.registrar_iana_id = parsed["registrar_iana_id"]
            profile.org_country = parsed["org_country"]
            profile.registered_at = parsed["registered_at"]
            profile.expires_at = parsed["expires_at"]
            profile.last_changed_at = parsed["last_changed_at"]
            profile.epp_status = parsed["epp_status"]
            profile.transfer_lock_active = parsed["transfer_lock_active"]
            profile.delete_lock_active = parsed["delete_lock_active"]
            profile.update_lock_active = parsed["update_lock_active"]
            profile.nameservers = parsed["nameservers"]
            profile.dnssec_delegation_signed = parsed["dnssec_delegation_signed"]
            profile.dnssec_ds_count = parsed["dnssec_ds_count"]
            profile.source_feeds.append("rdap")

        # 2. Google Public DNS Lookup (A, NS, MX, TXT, DMARC + fallback AAAA)
        if config.include_dns_resolution and not ledger.budget_stopped:
            a_data, _ = self._query_json_safe(
                fetcher, ledger, build_google_doh_url(domain, "A"), f"doh_a_{domain}", feeds_status, warnings
            )
            if isinstance(a_data, dict):
                raw_a, ad_a = parse_google_doh_answers(a_data, 1)
                pub_v4, blk_v4 = filter_public_ips(raw_a)
                profile.ipv4_addresses = pub_v4
                if blk_v4:
                    profile.notes.append(f"Blocked non-public resolved A IP(s): {', '.join(blk_v4)}")
                if ad_a is not None:
                    profile.dnssec_ad_validated = ad_a
                if "dns_google" not in profile.source_feeds:
                    profile.source_feeds.append("dns_google")

            if not profile.ipv4_addresses and not ledger.budget_stopped:
                aaaa_data, _ = self._query_json_safe(
                    fetcher, ledger, build_google_doh_url(domain, "AAAA"), f"doh_aaaa_{domain}", feeds_status, warnings
                )
                if isinstance(aaaa_data, dict):
                    raw_aaaa, ad_aaaa = parse_google_doh_answers(aaaa_data, 28)
                    pub_v6, blk_v6 = filter_public_ips(raw_aaaa)
                    profile.ipv6_addresses = pub_v6
                    if blk_v6:
                        profile.notes.append(f"Blocked non-public resolved AAAA IP(s): {', '.join(blk_v6)}")
                    if profile.dnssec_ad_validated is None and ad_aaaa is not None:
                        profile.dnssec_ad_validated = ad_aaaa

            if not ledger.budget_stopped:
                ns_data, _ = self._query_json_safe(
                    fetcher, ledger, build_google_doh_url(domain, "NS"), f"doh_ns_{domain}", feeds_status, warnings
                )
                if isinstance(ns_data, dict):
                    raw_ns, ad_ns = parse_google_doh_answers(ns_data, 2)
                    merged_ns = set(profile.nameservers)
                    for ns_val in raw_ns:
                        clean_ns = ns_val.strip().lower().rstrip(".")
                        if clean_ns:
                            merged_ns.add(clean_ns)
                    profile.nameservers = sorted(merged_ns)
                    if profile.dnssec_ad_validated is None and ad_ns is not None:
                        profile.dnssec_ad_validated = ad_ns

            if not ledger.budget_stopped:
                mx_data, _ = self._query_json_safe(
                    fetcher, ledger, build_google_doh_url(domain, "MX"), f"doh_mx_{domain}", feeds_status, warnings
                )
                if isinstance(mx_data, dict):
                    raw_mx, _ = parse_google_doh_answers(mx_data, 15)
                    profile.mx_records = [scrub_pii_text(m.rstrip(".")) for m in raw_mx[:10]]

            if not ledger.budget_stopped:
                txt_data, _ = self._query_json_safe(
                    fetcher, ledger, build_google_doh_url(domain, "TXT"), f"doh_txt_{domain}", feeds_status, warnings
                )
                if isinstance(txt_data, dict):
                    raw_txt, _ = parse_google_doh_answers(txt_data, 16)
                    profile.has_spf = any("v=spf1" in item.lower() for item in raw_txt)

            if not ledger.budget_stopped:
                dmarc_data, _ = self._query_json_safe(
                    fetcher,
                    ledger,
                    build_google_doh_url(f"_dmarc.{domain}", "TXT"),
                    f"doh_dmarc_{domain}",
                    feeds_status,
                    warnings,
                )
                if isinstance(dmarc_data, dict):
                    raw_dmarc, _ = parse_google_doh_answers(dmarc_data, 16)
                    profile.has_dmarc = any("v=dmarc1" in item.lower() for item in raw_dmarc)

        # 3. RIPEstat Network Info, RPKI & Announced Prefixes on primary public IP
        primary_ip = (
            profile.ipv4_addresses[0]
            if profile.ipv4_addresses
            else (profile.ipv6_addresses[0] if profile.ipv6_addresses else "")
        )
        profile.primary_ip = primary_ip
        if config.include_rpki_and_prefixes and primary_ip and not ledger.budget_stopped:
            ni_data, _ = self._query_json_safe(
                fetcher,
                ledger,
                build_ripestat_network_info_url(primary_ip),
                f"ripestat_network_info_{domain}",
                feeds_status,
                warnings,
            )
            if isinstance(ni_data, dict):
                asn, prefix = parse_ripestat_network_info(ni_data)
                if "ripestat_network_info" not in profile.source_feeds:
                    profile.source_feeds.append("ripestat_network_info")
                if asn is not None:
                    self._enrich_asn_details(
                        profile,
                        asn=asn,
                        prefix=prefix,
                        fetcher=fetcher,
                        ledger=ledger,
                        feeds_status=feeds_status,
                        warnings=warnings,
                        asn_overview_cache=asn_overview_cache,
                        asn_prefixes_cache=asn_prefixes_cache,
                    )

        return profile

    def _evaluate_ip(
        self,
        ip_addr: str,
        config: RadarConfig,
        fetcher: SafeRdapAsnFetcher,
        ledger: BillingLedger,
        feeds_status: Dict[str, Any],
        warnings: List[str],
        asn_overview_cache: Dict[int, Dict[str, str]],
        asn_prefixes_cache: Dict[int, Dict[str, Any]],
    ) -> DomainAsnRadarProfile:
        profile = DomainAsnRadarProfile(
            target=ip_addr,
            target_type="ip",
            primary_ip=ip_addr,
        )
        rdap_data, rdap_final = self._query_json_safe(
            fetcher, ledger, build_rdap_ip_url(ip_addr), f"rdap_ip_{ip_addr}", feeds_status, warnings
        )
        if isinstance(rdap_data, dict):
            parsed = parse_rdap_response(rdap_data, "ip", rdap_final)
            profile.rdap_authority_host = parsed["rdap_authority_host"]
            profile.rdap_handle = parsed["rdap_handle"]
            profile.network_name = parsed["network_name"]
            profile.registrar_name = parsed["registrar_name"]
            profile.org_country = parsed["org_country"]
            profile.asn_country = parsed["org_country"]
            profile.registered_at = parsed["registered_at"]
            profile.last_changed_at = parsed["last_changed_at"]
            profile.epp_status = parsed["epp_status"]
            profile.source_feeds.append("rdap")

        if config.include_rpki_and_prefixes and not ledger.budget_stopped:
            ni_data, _ = self._query_json_safe(
                fetcher,
                ledger,
                build_ripestat_network_info_url(ip_addr),
                f"ripestat_network_info_{ip_addr}",
                feeds_status,
                warnings,
            )
            if isinstance(ni_data, dict):
                asn, prefix = parse_ripestat_network_info(ni_data)
                if "ripestat_network_info" not in profile.source_feeds:
                    profile.source_feeds.append("ripestat_network_info")
                if asn is not None:
                    self._enrich_asn_details(
                        profile,
                        asn=asn,
                        prefix=prefix,
                        fetcher=fetcher,
                        ledger=ledger,
                        feeds_status=feeds_status,
                        warnings=warnings,
                        asn_overview_cache=asn_overview_cache,
                        asn_prefixes_cache=asn_prefixes_cache,
                    )

        return profile

    def _evaluate_asn(
        self,
        asn_str: str,
        config: RadarConfig,
        fetcher: SafeRdapAsnFetcher,
        ledger: BillingLedger,
        feeds_status: Dict[str, Any],
        warnings: List[str],
        asn_overview_cache: Dict[int, Dict[str, str]],
        asn_prefixes_cache: Dict[int, Dict[str, Any]],
    ) -> DomainAsnRadarProfile:
        asn_num = int(asn_str.upper().lstrip("AS"))
        profile = DomainAsnRadarProfile(
            target=f"AS{asn_num}",
            target_type="asn",
            primary_asn=asn_num,
            asn_label=f"AS{asn_num}",
        )
        rdap_data, rdap_final = self._query_json_safe(
            fetcher, ledger, build_rdap_autnum_url(asn_str), f"rdap_asn_AS{asn_num}", feeds_status, warnings
        )
        if isinstance(rdap_data, dict):
            parsed = parse_rdap_response(rdap_data, "asn", rdap_final)
            profile.rdap_authority_host = parsed["rdap_authority_host"]
            profile.rdap_handle = parsed["rdap_handle"]
            profile.network_name = parsed["network_name"]
            profile.registrar_name = parsed["registrar_name"]
            profile.org_country = parsed["org_country"]
            profile.asn_country = parsed["org_country"]
            profile.registered_at = parsed["registered_at"]
            profile.last_changed_at = parsed["last_changed_at"]
            profile.epp_status = parsed["epp_status"]
            profile.source_feeds.append("rdap")

        if config.include_rpki_and_prefixes and not ledger.budget_stopped:
            self._enrich_asn_details(
                profile,
                asn=asn_num,
                prefix="",
                fetcher=fetcher,
                ledger=ledger,
                feeds_status=feeds_status,
                warnings=warnings,
                asn_overview_cache=asn_overview_cache,
                asn_prefixes_cache=asn_prefixes_cache,
            )
            if profile.sample_announced_prefixes and not ledger.budget_stopped:
                first_pfx = profile.sample_announced_prefixes[0]
                profile.announced_prefix = first_pfx
                rpki_data, _ = self._query_json_safe(
                    fetcher,
                    ledger,
                    build_ripestat_rpki_validation_url(asn_num, first_pfx),
                    f"ripestat_rpki_AS{asn_num}",
                    feeds_status,
                    warnings,
                )
                if isinstance(rpki_data, dict):
                    rpki_info = parse_ripestat_rpki_validation(rpki_data)
                    profile.rpki_status = rpki_info["rpki_status"]
                    profile.rpki_roas_count = rpki_info["rpki_roas_count"]
                    profile.rpki_max_length = rpki_info["rpki_max_length"]
                    profile.rpki_validator = rpki_info["rpki_validator"]
                    if "ripestat_rpki" not in profile.source_feeds:
                        profile.source_feeds.append("ripestat_rpki")

        return profile

    def run(self, config: RadarConfig) -> RdapAsnRadarResult:
        """Execute full SSRF-hardened RDAP + RIPEstat + DoH pipeline and scoring."""
        now_utc = self._now_fn().astimezone(timezone.utc)
        fetcher = self._get_fetcher(config)
        ledger = BillingLedger(max_budget_usd=config.max_budget_usd)

        feeds_status: Dict[str, Any] = {}
        warnings: List[str] = []
        blocked_targets: List[Dict[str, str]] = []
        raw_profiles: List[DomainAsnRadarProfile] = []

        asn_overview_cache: Dict[int, Dict[str, str]] = {}
        asn_prefixes_cache: Dict[int, Dict[str, Any]] = {}

        if ledger.charge(EVENT_ACTOR_START, 1):
            for raw_target in config.targets:
                if ledger.budget_stopped:
                    warnings.append("Soft budget cap reached; skipping remaining targets.")
                    break
                target_type, normalized, reason = classify_target(raw_target)
                if target_type == "blocked":
                    msg = scrub_pii_text(reason or f"Target blocked: {raw_target}")
                    blocked_targets.append({"target": scrub_pii_text(str(raw_target)), "reason": msg})
                    warnings.append(f"SSRF target guard blocked '{scrub_pii_text(str(raw_target))}': {msg}")
                    continue

                if target_type == "domain":
                    prof = self._evaluate_domain(
                        normalized,
                        config,
                        fetcher,
                        ledger,
                        feeds_status,
                        warnings,
                        asn_overview_cache,
                        asn_prefixes_cache,
                    )
                elif target_type == "ip":
                    prof = self._evaluate_ip(
                        normalized,
                        config,
                        fetcher,
                        ledger,
                        feeds_status,
                        warnings,
                        asn_overview_cache,
                        asn_prefixes_cache,
                    )
                else:
                    prof = self._evaluate_asn(
                        normalized,
                        config,
                        fetcher,
                        ledger,
                        feeds_status,
                        warnings,
                        asn_overview_cache,
                        asn_prefixes_cache,
                    )

                score_profile(
                    prof,
                    now_utc=now_utc,
                    expiry_warning_days=config.expiry_warning_days,
                )
                raw_profiles.append(prof)
        else:
            warnings.append("Soft budget cap prevented actor-start initialization.")

        filtered = filter_and_sort_profiles(raw_profiles, config)

        emitted: List[DomainAsnRadarProfile] = []
        for prof in filtered:
            if not ledger.charge(EVENT_RECORD_EMITTED, 1):
                warnings.append("Soft budget cap reached while emitting records.")
                break
            emitted.append(prof)

        tier_counts: Dict[str, int] = {
            "TIER_1_TRUSTED": 0,
            "TIER_2_ESTABLISHED": 0,
            "TIER_3_CAUTION": 0,
            "TIER_4_HIGH_RISK": 0,
        }
        for prof in emitted:
            tier_counts[prof.trust_tier] = tier_counts.get(prof.trust_tier, 0) + 1

        avg_score = (
            round(sum(p.trust_score for p in emitted) / len(emitted), 2)
            if emitted
            else 0.0
        )
        top_target = emitted[0].target if emitted else None
        top_score = emitted[0].trust_score if emitted else None

        meta = {
            "run_timestamp": now_utc.isoformat(),
            "total_raw_scanned": len(raw_profiles),
            "total_returned": len(emitted),
            "tier_counts": tier_counts,
            "average_score": avg_score,
            "blocked_targets": blocked_targets,
            "warnings": warnings,
        }
        markdown_brief = render_rdap_asn_brief_markdown(meta, emitted)

        return RdapAsnRadarResult(
            run_timestamp=now_utc.isoformat(),
            targets_requested=list(config.targets),
            feeds_status=feeds_status,
            blocked_targets=blocked_targets,
            total_raw_scanned=len(raw_profiles),
            total_returned=len(emitted),
            tier_counts=tier_counts,
            average_score=avg_score,
            top_target=top_target,
            top_score=top_score,
            profiles=emitted,
            billing=ledger.to_dict(),
            markdown_brief=markdown_brief,
            warnings=warnings,
        )
