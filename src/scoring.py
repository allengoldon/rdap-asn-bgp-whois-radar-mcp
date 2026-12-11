"""Brand/KYB Domain & Network Trust scoring (0-100), filtering, and RDAP_ASN_BRIEF.md renderer."""

from __future__ import annotations

import math
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional

from src.models import DomainAsnRadarProfile, RadarConfig
from src.sources import parse_iso_datetime


def _assign_trust_tier(score: float) -> str:
    if score >= 80.0:
        return "TIER_1_TRUSTED"
    if score >= 60.0:
        return "TIER_2_ESTABLISHED"
    if score >= 40.0:
        return "TIER_3_CAUTION"
    return "TIER_4_HIGH_RISK"


def compute_lifecycle_dates(
    profile: DomainAsnRadarProfile,
    now_utc: datetime,
    expiry_warning_days: int = 30,
) -> DomainAsnRadarProfile:
    """Compute registration age and expiry countdown metrics relative to now_utc."""
    reg_dt = parse_iso_datetime(profile.registered_at)
    exp_dt = parse_iso_datetime(profile.expires_at)
    now = now_utc.astimezone(timezone.utc)

    if reg_dt is not None:
        age_days = max(0, (now - reg_dt).days)
        profile.registration_age_days = age_days
        profile.registration_age_years = round(age_days / 365.25, 2)

    if exp_dt is not None:
        rem_days = (exp_dt - now).days
        profile.expiry_countdown_days = rem_days
        if rem_days < 0:
            profile.expiry_status = "EXPIRED"
        elif rem_days <= 7:
            profile.expiry_status = "CRITICAL_EXPIRY"
        elif rem_days <= expiry_warning_days:
            profile.expiry_status = "EXPIRING_SOON"
        else:
            profile.expiry_status = "HEALTHY"
    else:
        profile.expiry_status = "NOT_APPLICABLE"

    return profile


def score_profile(
    profile: DomainAsnRadarProfile,
    now_utc: datetime,
    expiry_warning_days: int = 30,
) -> DomainAsnRadarProfile:
    """Compute 0-100 Brand/KYB Domain & Network Trust Score across 4 deterministic pillars."""
    compute_lifecycle_dates(profile, now_utc=now_utc, expiry_warning_days=expiry_warning_days)

    # Derive DNSSEC unified state
    if profile.target_type != "domain":
        if profile.dnssec_state == "UNKNOWN":
            profile.dnssec_state = "NOT_APPLICABLE"
    else:
        if profile.dnssec_delegation_signed is True and profile.dnssec_ad_validated is True:
            profile.dnssec_state = "SIGNED_VALIDATED"
        elif profile.dnssec_delegation_signed is True or profile.dnssec_ds_count > 0:
            profile.dnssec_state = "SIGNED_UNVERIFIED"
        elif profile.dnssec_delegation_signed is False:
            profile.dnssec_state = "UNSIGNED"
        elif profile.dnssec_ad_validated is True:
            profile.dnssec_state = "SIGNED_VALIDATED"
        else:
            profile.dnssec_state = "UNKNOWN"

    # Pillar 1: Registration Maturity & Lifecycle (0-30 pts)
    age_days = profile.registration_age_days
    if age_days is None:
        age_pts = 0.0
    elif age_days >= 3650:
        age_pts = 20.0
    elif age_days >= 1825:
        age_pts = 16.0
    elif age_days >= 730:
        age_pts = 12.0
    elif age_days >= 365:
        age_pts = 8.0
    elif age_days >= 90:
        age_pts = 4.0
    else:
        age_pts = 1.0

    exp_days = profile.expiry_countdown_days
    if profile.target_type == "domain":
        if exp_days is None:
            exp_pts = 3.0
        elif exp_days >= 365:
            exp_pts = 10.0
        elif exp_days >= 90:
            exp_pts = 8.0
        elif exp_days >= 30:
            exp_pts = 5.0
        elif exp_days >= 0:
            exp_pts = 2.0
        else:
            exp_pts = 0.0
    else:
        exp_pts = 7.0 if (profile.rdap_handle or profile.primary_asn) else 3.0
    pillar_lifecycle = round(age_pts + exp_pts, 2)

    # Pillar 2: Registry Lock & EPP Governance (0-20 pts)
    if profile.target_type == "domain":
        reg_pts = 6.0 if (profile.registrar_name or profile.registrar_iana_id) else 0.0
        lock_pts = 0.0
        if profile.transfer_lock_active:
            lock_pts += 7.0
        if profile.delete_lock_active:
            lock_pts += 4.0
        if profile.update_lock_active:
            lock_pts += 3.0
        if lock_pts == 0.0 and profile.epp_status:
            lock_pts = 2.0
    else:
        reg_pts = 8.0 if (profile.registrar_name or profile.rdap_authority_host) else 4.0
        lock_pts = 10.0 if (profile.rdap_handle or profile.network_name or profile.asn_holder) else 4.0
    pillar_governance = round(min(20.0, reg_pts + lock_pts), 2)

    # Pillar 3: DNS, DNSSEC & Email Auth Posture (0-25 pts)
    if profile.target_type == "domain":
        if profile.dnssec_state == "SIGNED_VALIDATED":
            dnssec_pts = 10.0
        elif profile.dnssec_state == "SIGNED_UNVERIFIED":
            dnssec_pts = 6.0
        else:
            dnssec_pts = 0.0

        ns_count = len(profile.nameservers)
        ns_pts = 5.0 if ns_count >= 2 else (2.5 if ns_count == 1 else 0.0)
        ip_pts = 3.0 if (profile.ipv4_addresses or profile.ipv6_addresses) else 0.0

        email_pts = 0.0
        if profile.has_spf:
            email_pts += 3.0
        if profile.has_dmarc:
            email_pts += 2.5
        if profile.mx_records:
            email_pts += 1.5
        pillar_dns = round(min(25.0, dnssec_pts + ns_pts + ip_pts + email_pts), 2)
    else:
        # IP / ASN targets don't carry domain DNSSEC/SPF; reward active RDAP + network metadata neutrally
        pillar_dns = 16.0 if (profile.rdap_handle and profile.org_country) else (
            12.0 if (profile.primary_asn or profile.rdap_handle) else 6.0
        )

    # Pillar 4: BGP Routing, ASN & RPKI Integrity (0-25 pts)
    if profile.rpki_status == "valid":
        rpki_pts = 15.0
    elif profile.rpki_status == "unknown":
        rpki_pts = 6.0
    elif profile.rpki_status == "invalid":
        rpki_pts = 0.0
    else:
        rpki_pts = 4.0

    asn_pts = 6.0 if (profile.primary_asn and profile.asn_holder) else (3.0 if profile.primary_asn else 0.0)
    pfx_total = profile.asn_total_announced_prefixes or 0
    if pfx_total > 0:
        footprint_pts = min(4.0, round((math.log10(pfx_total + 1.0) / 3.5) * 4.0, 2))
    else:
        footprint_pts = 0.0
    pillar_bgp = round(min(25.0, rpki_pts + asn_pts + footprint_pts), 2)

    total = round(
        min(100.0, pillar_lifecycle + pillar_governance + pillar_dns + pillar_bgp),
        2,
    )
    profile.trust_score = total
    profile.trust_tier = _assign_trust_tier(total)
    profile.score_breakdown = {
        "registration_maturity_lifecycle": pillar_lifecycle,
        "registry_lock_epp_governance": pillar_governance,
        "dns_dnssec_email_posture": pillar_dns,
        "bgp_routing_rpki_integrity": pillar_bgp,
    }
    return profile


def filter_and_sort_profiles(
    profiles: List[DomainAsnRadarProfile],
    config: RadarConfig,
) -> List[DomainAsnRadarProfile]:
    """Apply configured filters and sort order."""
    filtered: List[DomainAsnRadarProfile] = []
    for p in profiles:
        if config.min_trust_score > 0 and p.trust_score < config.min_trust_score:
            continue
        if config.require_dnssec and p.target_type == "domain" and p.dnssec_delegation_signed is not True:
            continue
        if config.require_rpki_valid and p.rpki_status != "valid":
            continue
        filtered.append(p)

    if config.sort_by == "registration_age_desc":
        filtered.sort(
            key=lambda p: (-(p.registration_age_days or -1), -p.trust_score, p.target)
        )
    elif config.sort_by == "expiry_countdown_asc":
        filtered.sort(
            key=lambda p: (
                p.expiry_countdown_days if p.expiry_countdown_days is not None else 999999,
                -p.trust_score,
                p.target,
            )
        )
    elif config.sort_by == "announced_prefixes_desc":
        filtered.sort(
            key=lambda p: (
                -(p.asn_total_announced_prefixes or -1),
                -p.trust_score,
                p.target,
            )
        )
    else:
        filtered.sort(key=lambda p: (-p.trust_score, p.target))

    return filtered[: config.max_results]


def render_rdap_asn_brief_markdown(
    meta: Mapping[str, Any],
    profiles: List[DomainAsnRadarProfile],
) -> str:
    """Render executive RDAP_ASN_BRIEF.md Markdown brief (Zero-PII)."""
    run_ts = str(meta.get("run_timestamp") or "")
    tier_counts = meta.get("tier_counts") or {}
    warnings = meta.get("warnings") or []
    blocked = meta.get("blocked_targets") or []

    lines: List[str] = [
        "# RDAP_ASN_BRIEF.md — Official RDAP + RIPEstat ASN/RPKI & DNS KYB Trust Brief",
        "",
        f"- **Generated (UTC):** `{run_ts}`",
        f"- **Targets Evaluated:** `{meta.get('total_raw_scanned', len(profiles))}` | **Returned:** `{len(profiles)}` | **Blocked (SSRF Guard):** `{len(blocked)}` | **Average KYB Trust Score:** `{meta.get('average_score', 0.0)}/100`",
        f"- **Trust Tiers:** `TIER_1_TRUSTED={tier_counts.get('TIER_1_TRUSTED', 0)}`, `TIER_2_ESTABLISHED={tier_counts.get('TIER_2_ESTABLISHED', 0)}`, `TIER_3_CAUTION={tier_counts.get('TIER_3_CAUTION', 0)}`, `TIER_4_HIGH_RISK={tier_counts.get('TIER_4_HIGH_RISK', 0)}`",
        "",
        "## 1. Brand / KYB Domain & Network Trust Ranking (0–100)",
        "",
        "| Rank | Target | Type | Score | Tier | Age (Yrs) | Expiry (Days) | Registrar / RIR | EPP Locks | DNSSEC | ASN | RPKI |",
        "| ---: | --- | --- | ---: | --- | ---: | ---: | --- | --- | --- | --- | --- |",
    ]

    for idx, p in enumerate(profiles, start=1):
        age_str = f"{p.registration_age_years:.1f}" if p.registration_age_years is not None else "N/A"
        exp_str = f"{p.expiry_countdown_days}d ({p.expiry_status})" if p.expiry_countdown_days is not None else p.expiry_status
        locks = []
        if p.transfer_lock_active:
            locks.append("T")
        if p.delete_lock_active:
            locks.append("D")
        if p.update_lock_active:
            locks.append("U")
        lock_str = "+".join(locks) if locks else ("RIR" if p.target_type != "domain" else "NONE")
        reg_str = p.registrar_name or p.rdap_authority_host or "N/A"
        asn_str = p.asn_label or "N/A"
        lines.append(
            f"| {idx} | `{p.target}` | {p.target_type} | {p.trust_score:.2f} | {p.trust_tier} | "
            f"{age_str} | {exp_str} | {reg_str} | {lock_str} | {p.dnssec_state} | {asn_str} | {p.rpki_status} |"
        )

    lines.extend(
        [
            "",
            "## 2. BGP Prefix Announcements, ASN Holder & DNS Posture",
            "",
            "| Target | Primary IP | BGP Prefix | ASN & Holder | Prefixes (v4 / v6) | NS Count | SPF / DMARC |",
            "| --- | --- | --- | --- | ---: | ---: | --- |",
        ]
    )

    for p in profiles:
        holder_str = f"{p.asn_label} ({p.asn_holder})" if p.asn_label and p.asn_holder else (p.asn_label or "N/A")
        if p.asn_total_announced_prefixes is not None:
            pfx_str = f"{p.asn_total_announced_prefixes} ({p.asn_ipv4_prefixes_count or 0} / {p.asn_ipv6_prefixes_count or 0})"
        else:
            pfx_str = "N/A"
        email_auth = f"SPF={'Y' if p.has_spf else 'N'} / DMARC={'Y' if p.has_dmarc else 'N'}" if p.target_type == "domain" else "N/A"
        lines.append(
            f"| `{p.target}` | `{p.primary_ip or 'N/A'}` | `{p.announced_prefix or 'N/A'}` | "
            f"{holder_str} | {pfx_str} | {len(p.nameservers)} | {email_auth} |"
        )

    if blocked:
        lines.extend(["", "## 3. Blocked Non-Public / SSRF Guard Targets", ""])
        for b in blocked:
            lines.append(f"- `{b.get('target', '')}`: {b.get('reason', 'Blocked by SSRF policy')}")

    if warnings:
        lines.extend(["", "## 4. Upstream Feed Notes & Graceful Non-Bypass Log", ""])
        for w in warnings:
            lines.append(f"- {w}")

    lines.extend(
        [
            "",
            "---",
            "*Sources: IANA/RIR RDAP (`rdap.org`, `rdap.verisign.com`, `rdap.arin.net`, `rdap.ripe.net`, `rdap.apnic.net`), RIPE NCC RIPEstat (`stat.ripe.net`), and Google Public DNS (`dns.google`). Strictly DNS-pinned HTTPS SSRF-allowlisted, 32 MiB bounded, Zero-PII scrubbed.*",
            "",
        ]
    )
    return "\n".join(lines)
