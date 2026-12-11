"""Official IANA/RIR RDAP, RIPEstat, and Google Public DNS URL builders & Zero-PII parsers."""

from __future__ import annotations

import ipaddress
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from src.models import (
    ALLOWED_RDAP_ASN_PATH_PREFIXES,
    GOOGLE_DOH_BASE,
    RDAP_BOOTSTRAP_BASE,
    RIPESTAT_DATA_BASE,
    is_non_public_ip,
    scrub_pii_text,
)


def build_rdap_domain_url(domain: str) -> str:
    clean = urllib.parse.quote(domain.strip().lower().rstrip("."), safe=".")
    return f"{RDAP_BOOTSTRAP_BASE}/domain/{clean}"


def build_rdap_ip_url(ip_addr: str) -> str:
    clean = urllib.parse.quote(ip_addr.strip(), safe=":.")
    return f"{RDAP_BOOTSTRAP_BASE}/ip/{clean}"


def build_rdap_autnum_url(asn: str) -> str:
    asn_digits = str(asn).upper().lstrip("AS").strip()
    return f"{RDAP_BOOTSTRAP_BASE}/autnum/{urllib.parse.quote(asn_digits, safe='')}"


def build_google_doh_url(name: str, record_type: str = "A") -> str:
    params = urllib.parse.urlencode(
        {"name": name.strip().lower().rstrip("."), "type": record_type.upper()}
    )
    return f"{GOOGLE_DOH_BASE}?{params}"


def build_ripestat_network_info_url(resource: str) -> str:
    params = urllib.parse.urlencode({"resource": resource.strip()})
    return f"{RIPESTAT_DATA_BASE}/network-info/data.json?{params}"


def build_ripestat_rpki_validation_url(asn: int, prefix: str) -> str:
    params = urllib.parse.urlencode({"resource": str(int(asn)), "prefix": prefix.strip()})
    return f"{RIPESTAT_DATA_BASE}/rpki-validation/data.json?{params}"


def build_ripestat_as_overview_url(asn: int) -> str:
    params = urllib.parse.urlencode({"resource": f"AS{int(asn)}"})
    return f"{RIPESTAT_DATA_BASE}/as-overview/data.json?{params}"


def build_ripestat_announced_prefixes_url(asn: int) -> str:
    params = urllib.parse.urlencode({"resource": f"AS{int(asn)}"})
    return f"{RIPESTAT_DATA_BASE}/announced-prefixes/data.json?{params}"


def parse_iso_datetime(raw: Any) -> Optional[datetime]:
    """Parse ISO-8601 RDAP timestamps cleanly across Python 3.9+."""
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(text[:19], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _extract_vcard_org_name(entity: Mapping[str, Any]) -> str:
    """Extract organization/registrar name from RDAP vcardArray without touching PII fields."""
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return ""
    fn_val = ""
    org_val = ""
    kind_val = ""
    for prop in vcard[1]:
        if not isinstance(prop, list) or len(prop) < 4:
            continue
        prop_name = str(prop[0] or "").strip().lower()
        val = prop[3]
        if prop_name == "kind" and isinstance(val, str):
            kind_val = val.strip().lower()
        elif prop_name == "fn" and isinstance(val, str) and not fn_val:
            fn_val = val.strip()
        elif prop_name == "org":
            if isinstance(val, str) and not org_val:
                org_val = val.strip()
            elif isinstance(val, list) and val and not org_val:
                org_val = str(val[0]).strip()
    # Never emit individual person names
    if kind_val == "individual":
        return scrub_pii_text(org_val) if org_val else ""
    chosen = org_val or fn_val
    return scrub_pii_text(chosen)


def _extract_registrar_info(entities: Any) -> Tuple[str, str]:
    """Extract only registrar name and IANA ID from RDAP entities (Zero-PII)."""
    if not isinstance(entities, list):
        return "", ""
    for ent in entities:
        if not isinstance(ent, Mapping):
            continue
        roles = [str(r).strip().lower() for r in (ent.get("roles") or [])]
        if "registrar" not in roles:
            continue
        name = _extract_vcard_org_name(ent)
        iana_id = ""
        pub_ids = ent.get("publicIds")
        if isinstance(pub_ids, list):
            for pid in pub_ids:
                if isinstance(pid, Mapping) and pid.get("identifier"):
                    iana_id = scrub_pii_text(str(pid.get("identifier")).strip())
                    break
        if not iana_id and ent.get("handle"):
            handle = str(ent.get("handle")).strip()
            if handle.isdigit():
                iana_id = handle
        return name, iana_id
    return "", ""


def _extract_events(events: Any) -> Dict[str, str]:
    """Extract canonical registration, expiration, and last_changed ISO dates from RDAP events."""
    out: Dict[str, str] = {
        "registered_at": "",
        "expires_at": "",
        "last_changed_at": "",
    }
    if not isinstance(events, list):
        return out
    for ev in events:
        if not isinstance(ev, Mapping):
            continue
        action = str(ev.get("eventAction") or "").strip().lower()
        date_str = str(ev.get("eventDate") or "").strip()
        if not date_str:
            continue
        if action == "registration" and not out["registered_at"]:
            out["registered_at"] = date_str
        elif action == "expiration" and not out["expires_at"]:
            out["expires_at"] = date_str
        elif action in ("last changed", "last_changed") and not out["last_changed_at"]:
            out["last_changed_at"] = date_str
    return out


def parse_rdap_response(
    payload: Mapping[str, Any],
    target_type: str,
    final_url: str = "",
) -> Dict[str, Any]:
    """Parse RDAP domain/ip/autnum JSON strictly into Zero-PII registry fields."""
    events_map = _extract_events(payload.get("events"))
    raw_status = payload.get("status")
    epp_status = sorted(
        {
            scrub_pii_text(str(s).strip())
            for s in (raw_status if isinstance(raw_status, list) else [])
            if str(s).strip()
        }
    )
    status_lower = {s.lower().replace(" ", "") for s in epp_status}

    transfer_lock = any(
        k in status_lower for k in ("clienttransferprohibited", "servertransferprohibited")
    )
    delete_lock = any(
        k in status_lower for k in ("clientdeleteprohibited", "serverdeleteprohibited")
    )
    update_lock = any(
        k in status_lower for k in ("clientupdateprohibited", "serverupdateprohibited")
    )

    nameservers: List[str] = []
    raw_ns = payload.get("nameservers")
    if isinstance(raw_ns, list):
        for ns_obj in raw_ns:
            if isinstance(ns_obj, Mapping) and ns_obj.get("ldhName"):
                ns_host = str(ns_obj["ldhName"]).strip().lower().rstrip(".")
                if ns_host and ns_host not in nameservers:
                    nameservers.append(ns_host)
    nameservers.sort()

    secure_dns = payload.get("secureDNS")
    delegation_signed: Optional[bool] = None
    ds_count = 0
    if isinstance(secure_dns, Mapping):
        if "delegationSigned" in secure_dns and isinstance(
            secure_dns["delegationSigned"], bool
        ):
            delegation_signed = secure_dns["delegationSigned"]
        ds_data = secure_dns.get("dsData")
        if isinstance(ds_data, list):
            ds_count = len(ds_data)

    registrar_name, registrar_iana_id = _extract_registrar_info(payload.get("entities"))
    network_name = scrub_pii_text(str(payload.get("name") or "").strip())
    org_country = scrub_pii_text(str(payload.get("country") or "").strip().upper())
    handle = scrub_pii_text(str(payload.get("handle") or "").strip())

    authority_host = ""
    if final_url:
        authority_host = (urllib.parse.urlparse(final_url).hostname or "").lower()
    if target_type in ("ip", "asn") and not registrar_name:
        if "arin" in authority_host:
            registrar_name = "ARIN"
        elif "ripe" in authority_host:
            registrar_name = "RIPE NCC"
        elif "apnic" in authority_host:
            registrar_name = "APNIC"
        elif authority_host:
            registrar_name = authority_host

    return {
        "rdap_authority_host": authority_host,
        "rdap_handle": handle,
        "network_name": network_name,
        "registrar_name": registrar_name,
        "registrar_iana_id": registrar_iana_id,
        "org_country": org_country,
        "registered_at": events_map["registered_at"],
        "expires_at": events_map["expires_at"],
        "last_changed_at": events_map["last_changed_at"],
        "epp_status": epp_status,
        "transfer_lock_active": transfer_lock,
        "delete_lock_active": delete_lock,
        "update_lock_active": update_lock,
        "nameservers": nameservers,
        "dnssec_delegation_signed": delegation_signed,
        "dnssec_ds_count": ds_count,
    }


def parse_google_doh_answers(payload: Mapping[str, Any], expected_type: int) -> Tuple[List[str], Optional[bool]]:
    """Extract typed record strings and DNSSEC AD flag from dns.google/resolve JSON."""
    ad_flag = payload.get("AD") if isinstance(payload.get("AD"), bool) else None
    answers = payload.get("Answer")
    values: List[str] = []
    if isinstance(answers, list):
        for ans in answers:
            if not isinstance(ans, Mapping):
                continue
            if ans.get("type") != expected_type:
                continue
            data = str(ans.get("data") or "").strip()
            if data:
                values.append(data)
    return values, ad_flag


def parse_ripestat_network_info(payload: Mapping[str, Any]) -> Tuple[Optional[int], str]:
    """Extract primary ASN and announced prefix from RIPEstat network-info response."""
    data = payload.get("data")
    if not isinstance(data, Mapping):
        return None, ""
    asns = data.get("asns")
    primary_asn: Optional[int] = None
    if isinstance(asns, list):
        for item in asns:
            text = str(item or "").strip().upper().lstrip("AS")
            if text.isdigit():
                primary_asn = int(text)
                break
    prefix = scrub_pii_text(str(data.get("prefix") or "").strip())
    return primary_asn, prefix


def parse_ripestat_rpki_validation(payload: Mapping[str, Any]) -> Dict[str, Any]:
    """Extract RPKI status, validating ROAs count, max length, and validator."""
    data = payload.get("data")
    if not isinstance(data, Mapping):
        return {
            "rpki_status": "unknown",
            "rpki_roas_count": 0,
            "rpki_max_length": None,
            "rpki_validator": "",
        }
    status = str(data.get("status") or "unknown").strip().lower()
    roas = data.get("validating_roas")
    roas_list = roas if isinstance(roas, list) else []
    max_len: Optional[int] = None
    for roa in roas_list:
        if isinstance(roa, Mapping) and roa.get("max_length") is not None:
            try:
                max_len = int(roa["max_length"])
                break
            except (TypeError, ValueError):
                pass
    return {
        "rpki_status": status,
        "rpki_roas_count": len(roas_list),
        "rpki_max_length": max_len,
        "rpki_validator": scrub_pii_text(str(data.get("validator") or "").strip()),
    }


def parse_ripestat_as_overview(payload: Mapping[str, Any]) -> Dict[str, str]:
    """Extract ASN holder and registry block from RIPEstat as-overview response."""
    data = payload.get("data")
    if not isinstance(data, Mapping):
        return {"asn_holder": "", "asn_registry_block": ""}
    holder = scrub_pii_text(str(data.get("holder") or "").strip())
    block = data.get("block")
    block_desc = ""
    if isinstance(block, Mapping):
        block_desc = scrub_pii_text(str(block.get("desc") or block.get("name") or "").strip())
    return {"asn_holder": holder, "asn_registry_block": block_desc}


def parse_ripestat_announced_prefixes(
    payload: Mapping[str, Any],
    preferred_prefix: str = "",
) -> Dict[str, Any]:
    """Summarize IPv4/IPv6 announced prefixes from RIPEstat announced-prefixes response."""
    data = payload.get("data")
    if not isinstance(data, Mapping):
        return {
            "total": 0,
            "ipv4_count": 0,
            "ipv6_count": 0,
            "sample": [],
        }
    raw_prefixes = data.get("prefixes")
    if not isinstance(raw_prefixes, list):
        return {"total": 0, "ipv4_count": 0, "ipv6_count": 0, "sample": []}

    unique_prefixes: List[str] = []
    seen = set()
    v4_count = 0
    v6_count = 0
    for entry in raw_prefixes:
        if not isinstance(entry, Mapping):
            continue
        pfx = str(entry.get("prefix") or "").strip()
        if not pfx or pfx in seen:
            continue
        seen.add(pfx)
        try:
            net = ipaddress.ip_network(pfx, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                v4_count += 1
            else:
                v6_count += 1
        except ValueError:
            pass
        unique_prefixes.append(pfx)

    sample: List[str] = []
    if preferred_prefix and preferred_prefix in seen:
        sample.append(preferred_prefix)
    for pfx in unique_prefixes:
        if pfx not in sample:
            sample.append(pfx)
        if len(sample) >= 5:
            break

    return {
        "total": len(unique_prefixes),
        "ipv4_count": v4_count,
        "ipv6_count": v6_count,
        "sample": sample,
    }


def filter_public_ips(candidates: Sequence[str]) -> Tuple[List[str], List[str]]:
    """Split candidate IPs into (public_ips, blocked_ssrf_ips)."""
    public_ips: List[str] = []
    blocked: List[str] = []
    for raw in candidates:
        text = str(raw).strip()
        try:
            ip_obj = ipaddress.ip_address(text)
            norm = str(ip_obj)
        except ValueError:
            continue
        if is_non_public_ip(norm):
            if norm not in blocked:
                blocked.append(norm)
        elif norm not in public_ips:
            public_ips.append(norm)
    return public_ips, blocked


def get_supported_sources_catalog() -> Dict[str, Any]:
    """Return structured metadata about official RDAP/RIPEstat/DNS endpoints, SSRF allowlist, and scoring."""
    return {
        "official_apis": [
            {
                "id": "iana_rir_rdap",
                "name": "IANA / RIR Official RDAP JSON APIs",
                "bootstrap_url": RDAP_BOOTSTRAP_BASE,
                "allowlisted_authorities": [
                    "rdap.org",
                    "rdap.verisign.com",
                    "rdap.arin.net",
                    "rdap.ripe.net",
                    "rdap.apnic.net",
                ],
                "auth_required": False,
                "capabilities": [
                    "domain_registration_age_and_expiry",
                    "registrar_iana_id_and_epp_locks",
                    "ip_network_allocation_metadata",
                    "rdap_secure_dns_ds_status",
                ],
            },
            {
                "id": "ripestat",
                "name": "RIPE NCC RIPEstat Public Routing & RPKI Data API",
                "base_url": RIPESTAT_DATA_BASE,
                "endpoints": [
                    "network-info/data.json",
                    "rpki-validation/data.json",
                    "announced-prefixes/data.json",
                    "as-overview/data.json",
                ],
                "auth_required": False,
            },
            {
                "id": "google_public_dns",
                "name": "Google Public DNS over HTTPS JSON API",
                "base_url": GOOGLE_DOH_BASE,
                "auth_required": False,
                "capabilities": ["A_AAAA_resolution", "NS_MX_TXT_SPF_DMARC", "DNSSEC_AD_flag"],
            },
        ],
        "ssrf_allowlist": {
            host: list(prefixes)
            for host, prefixes in ALLOWED_RDAP_ASN_PATH_PREFIXES.items()
        },
        "security_controls": {
            "dns_pinned_https": True,
            "max_response_bytes": 32 * 1024 * 1024,
            "public_non_private_targets_only": True,
            "zero_pii_scrubbing": True,
            "graceful_non_bypass_on_401_403_410_429": True,
        },
        "scoring_pillars": {
            "registration_maturity_lifecycle": "0-30 pts (Registration age + Expiry runway)",
            "registry_lock_epp_governance": "0-20 pts (Registrar/RIR transparency + EPP transfer/delete/update locks)",
            "dns_dnssec_email_posture": "0-25 pts (DNSSEC AD/DS validation + NS redundancy + A/AAAA + SPF/DMARC)",
            "bgp_routing_rpki_integrity": "0-25 pts (RPKI ROA validation + ASN holder verification + BGP prefix footprint)",
        },
    }
