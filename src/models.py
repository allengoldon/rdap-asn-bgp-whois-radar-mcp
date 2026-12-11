"""Data models, official RDAP/RIPEstat/DNS allowlists, SSRF target guards, and Zero-PII scrubbers."""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, FrozenSet, Iterable, List, Mapping, Optional, Tuple

DEFAULT_USER_AGENT: str = (
    "DevPulseLabs rdap-asn-bgp-whois-radar-mcp/0.1.0 "
    "(https://github.com/allengoldon/rdap-asn-bgp-whois-radar-mcp)"
)

RDAP_BOOTSTRAP_BASE: str = "https://rdap.org"
RIPESTAT_DATA_BASE: str = "https://stat.ripe.net/data"
GOOGLE_DOH_BASE: str = "https://dns.google/resolve"

ALLOWED_RDAP_ASN_PATH_PREFIXES: Dict[str, Tuple[str, ...]] = {
    "rdap.org": ("/domain/", "/ip/", "/autnum/"),
    "rdap.verisign.com": ("/com/", "/net/", "/edu/", "/domain/"),
    "rdap.arin.net": (
        "/registry/ip/",
        "/registry/autnum/",
        "/registry/domain/",
        "/ip/",
        "/autnum/",
        "/domain/",
    ),
    "rdap.ripe.net": ("/ip/", "/autnum/", "/domain/"),
    "rdap.apnic.net": ("/ip/", "/autnum/", "/domain/"),
    "stat.ripe.net": (
        "/data/network-info/data.json",
        "/data/rpki-validation/data.json",
        "/data/announced-prefixes/data.json",
        "/data/as-overview/data.json",
    ),
    "dns.google": ("/resolve",),
}

DEFAULT_TARGETS: Tuple[str, ...] = ("example.com", "cloudflare.com", "1.1.1.1")
SUPPORTED_SORT_MODES: Tuple[str, ...] = (
    "trust_score_desc",
    "registration_age_desc",
    "expiry_countdown_asc",
    "announced_prefixes_desc",
)

BLOCKED_HOSTNAMES: FrozenSet[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

BLOCKED_HOSTNAME_SUFFIXES: Tuple[str, ...] = (
    ".localhost",
    ".local",
    ".localdomain",
    ".internal",
    ".home.arpa",
    ".lan",
    ".corp",
)

BLOCKED_V4_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
)

BLOCKED_V6_NETWORKS = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)

METADATA_IPS: FrozenSet[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)

_HOSTNAME_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ASN_RE = re.compile(r"^AS(\d{1,10})$", re.IGNORECASE)

_SENSITIVE_KEY_NAMES: FrozenSet[str] = frozenset(
    {
        "email",
        "e_mail",
        "personal_email",
        "abuse_email",
        "registrant_name",
        "registrant",
        "registrant_email",
        "registrant_phone",
        "registrant_address",
        "individual_name",
        "person_name",
        "admin_contact",
        "tech_contact",
        "billing_contact",
        "vcard",
        "vcardarray",
        "phone",
        "telephone",
        "tel",
        "mobile",
        "fax",
        "ssn",
        "address",
        "street_address",
        "home_address",
        "postal_address",
        "adr",
        "api_key",
        "apikey",
        "access_token",
        "authorization",
        "secret",
        "password",
    }
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)"
)
_INTL_PHONE_RE = re.compile(
    r"(?<!\w)\+\d{1,3}[-.\s]?\d{2,4}[-.\s]?\d{3,4}[-.\s]?\d{3,4}(?!\w)"
)
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_ZIP4_RE = re.compile(r"\b\d{5}-\d{4}\b")
_STREET_RE = re.compile(
    r"\b\d{1,5}\s+[A-Za-z0-9.\s]{2,32}\s+(?:Street|St|Avenue|Ave|Boulevard|Blvd|Road|Rd|Drive|Dr|Lane|Ln|Way|Court|Ct)\b",
    re.IGNORECASE,
)
_SECRET_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|apify_api_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{24,})\b"
)


def sanitize_user_agent(raw: Optional[str]) -> str:
    """Return a single-line safe descriptive User-Agent header."""
    if not raw or not isinstance(raw, str):
        return DEFAULT_USER_AGENT
    cleaned = re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", raw).strip()
    return cleaned[:180] if len(cleaned) >= 4 else DEFAULT_USER_AGENT


def scrub_pii_text(text: Optional[str]) -> str:
    """Strip personal emails, phone numbers, SSNs, street addresses, and tokens."""
    if not text or not isinstance(text, str):
        return ""
    cleaned = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    cleaned = _SSN_RE.sub("[REDACTED_SSN]", cleaned)
    cleaned = _INTL_PHONE_RE.sub("[REDACTED_PHONE]", cleaned)
    cleaned = _PHONE_RE.sub("[REDACTED_PHONE]", cleaned)
    cleaned = _ZIP4_RE.sub("[REDACTED_ZIP]", cleaned)
    cleaned = _STREET_RE.sub("[REDACTED_ADDRESS]", cleaned)
    cleaned = _SECRET_TOKEN_RE.sub("[REDACTED_TOKEN]", cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def scrub_pii_dict(payload: Any) -> Any:
    """Recursively strip sensitive keys and scrub PII strings from a JSON-like object."""
    if isinstance(payload, dict):
        sanitized: Dict[str, Any] = {}
        for k, v in payload.items():
            key_str = str(k)
            if key_str.strip().lower() in _SENSITIVE_KEY_NAMES:
                continue
            sanitized[key_str] = scrub_pii_dict(v)
        return sanitized
    if isinstance(payload, list):
        return [scrub_pii_dict(item) for item in payload]
    if isinstance(payload, str):
        return scrub_pii_text(payload)
    return payload


def is_non_public_ip(ip_text: str) -> bool:
    """Return True if IP is loopback, private, CGNAT, link-local, multicast, or metadata."""
    cleaned = str(ip_text or "").split("%", 1)[0].strip()
    if not cleaned or cleaned in METADATA_IPS:
        return True
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return True

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if isinstance(addr, ipaddress.IPv4Address):
        if any(addr in net for net in BLOCKED_V4_NETWORKS):
            return True
    else:
        if any(addr in net for net in BLOCKED_V6_NETWORKS):
            return True

    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    )


def is_obfuscated_ip_host(hostname: str) -> bool:
    """Reject direct IP literals and decimal/octal/hex IPv4 obfuscations."""
    stripped = hostname.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        pass

    parts = stripped.split(".")
    if 1 <= len(parts) <= 4 and all(p != "" for p in parts):
        numeric_like = True
        has_non_decimal = False
        for part in parts:
            if part.startswith(("0x", "0X")):
                try:
                    int(part, 16)
                    has_non_decimal = True
                    continue
                except ValueError:
                    numeric_like = False
                    break
            if part.isdigit():
                if len(part) > 1 and part.startswith("0"):
                    has_non_decimal = True
                continue
            numeric_like = False
            break
        if numeric_like and (has_non_decimal or len(parts) < 4):
            return True
    return False


def is_valid_public_hostname(hostname: str) -> bool:
    """Verify RFC 1123 multi-label hostname with non-numeric TLD >= 2 chars."""
    if not hostname or len(hostname) > 253:
        return False
    labels = hostname.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not _HOSTNAME_LABEL_RE.match(label):
            return False
    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit():
        return False
    return True


def is_private_or_reserved_asn(asn_num: int) -> bool:
    """Return True if ASN falls into private, documentation, or reserved ranges."""
    if asn_num <= 0 or asn_num == 23456:
        return True
    if 64496 <= asn_num <= 65535:
        return True
    if 4200000000 <= asn_num <= 4294967295:
        return True
    return False


def classify_target(raw_target: str) -> Tuple[str, str, Optional[str]]:
    """Classify and SSRF-validate a user target into (target_type, normalized, block_reason).

    target_type is one of: 'domain', 'ip', 'asn', 'blocked'.
    """
    cleaned = str(raw_target or "").strip()
    if not cleaned:
        return "blocked", "", "Empty target"
    if any(ch.isspace() or ord(ch) < 32 for ch in cleaned):
        return "blocked", cleaned, "Target contains whitespace or control characters"

    if "://" in cleaned or "/" in cleaned or "@" in cleaned or "?" in cleaned or "#" in cleaned:
        return "blocked", cleaned, "Target must be a bare domain, public IP, or AS<num> without URL/path/credentials"

    # 1. Explicit AS<digits> ASN target
    asn_match = _ASN_RE.match(cleaned)
    if asn_match:
        asn_num = int(asn_match.group(1))
        if is_private_or_reserved_asn(asn_num):
            return "blocked", f"AS{asn_num}", f"Private or reserved ASN blocked: AS{asn_num}"
        return "asn", f"AS{asn_num}", None

    # 2. Direct IPv4/IPv6 literal
    ip_candidate = cleaned.strip("[]")
    try:
        ip_obj = ipaddress.ip_address(ip_candidate)
        ip_norm = str(ip_obj)
        if is_non_public_ip(ip_norm):
            return "blocked", ip_norm, f"Non-public/loopback/private/IMDS IP target blocked: {ip_norm}"
        return "ip", ip_norm, None
    except ValueError:
        pass

    # 3. Domain hostname
    host = cleaned.lower().rstrip(".")
    if host in BLOCKED_HOSTNAMES or any(host.endswith(sfx) for sfx in BLOCKED_HOSTNAME_SUFFIXES):
        return "blocked", host, f"Internal or reserved hostname blocked: {host}"
    if is_obfuscated_ip_host(host):
        return "blocked", host, f"Obfuscated IP target blocked: {host}"
    if not is_valid_public_hostname(host):
        return "blocked", host, f"Invalid or non-public domain hostname blocked: {host}"

    return "domain", host, None


def normalize_raw_targets(raw: Any) -> List[str]:
    """Parse target lists or comma/newline-separated strings into unique raw target strings."""
    items: List[str] = []
    if isinstance(raw, str):
        items = [part.strip() for part in re.split(r"[,;\n]+", raw) if part.strip()]
    elif isinstance(raw, Iterable) and not isinstance(raw, (bytes, Mapping)):
        items = [str(x).strip() for x in raw if str(x).strip()]

    deduped: List[str] = []
    seen = set()
    for item in items:
        key = item.lower().rstrip(".")
        if key and key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped or list(DEFAULT_TARGETS)


def parse_optional_budget_usd(raw: Any) -> Optional[float]:
    """Parse finite non-negative USD budget cap; treat inf/NaN/None/<=0 as unlimited."""
    if raw is None or isinstance(raw, bool):
        return None
    try:
        numeric = float(raw)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(numeric) or numeric <= 0.0:
        return None
    return numeric


def _parse_bool(value: Any, default: bool) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "y", "on"):
        return True
    if text in ("0", "false", "no", "n", "off"):
        return False
    return default


@dataclass
class RadarConfig:
    """Normalized configuration for Official RDAP + RIPEstat ASN/RPKI & DNS Radar."""

    targets: List[str] = field(default_factory=lambda: list(DEFAULT_TARGETS))
    include_dns_resolution: bool = True
    include_rpki_and_prefixes: bool = True
    expiry_warning_days: int = 30
    min_trust_score: float = 0.0
    require_dnssec: bool = False
    require_rpki_valid: bool = False
    sort_by: str = "trust_score_desc"
    max_results: int = 25
    user_agent: str = DEFAULT_USER_AGENT
    max_budget_usd: Optional[float] = None

    @classmethod
    def from_input(
        cls,
        raw: Optional[Mapping[str, Any]],
        env_max_charge_usd: Optional[str] = None,
        env_user_agent: Optional[str] = None,
    ) -> "RadarConfig":
        data = dict(raw or {})
        raw_targets = data.get("targets")
        if raw_targets is None:
            raw_targets = data.get("domains") or data.get("target") or data.get("domain")
        targets = normalize_raw_targets(raw_targets)

        include_dns = _parse_bool(
            data.get("includeDnsResolution", data.get("include_dns_resolution")),
            True,
        )
        include_rpki = _parse_bool(
            data.get("includeRpkiAndPrefixes", data.get("include_rpki_and_prefixes")),
            True,
        )

        try:
            expiry_warn = int(
                data.get("expiryWarningDays", data.get("expiry_warning_days", 30)) or 30
            )
        except (TypeError, ValueError):
            expiry_warn = 30
        expiry_warn = max(7, min(180, expiry_warn))

        try:
            min_score = float(
                data.get("minTrustScore", data.get("min_trust_score", 0.0)) or 0.0
            )
            min_score = max(0.0, min(100.0, min_score)) if math.isfinite(min_score) else 0.0
        except (TypeError, ValueError):
            min_score = 0.0

        req_dnssec = _parse_bool(
            data.get("requireDnssec", data.get("require_dnssec")),
            False,
        )
        req_rpki = _parse_bool(
            data.get("requireRpkiValid", data.get("require_rpki_valid")),
            False,
        )

        sort_raw = str(
            data.get("sortBy", data.get("sort_by", "trust_score_desc")) or "trust_score_desc"
        ).strip()
        sort_by = sort_raw if sort_raw in SUPPORTED_SORT_MODES else "trust_score_desc"

        try:
            max_results = int(data.get("maxResults", data.get("max_results", 25)) or 25)
        except (TypeError, ValueError):
            max_results = 25
        max_results = max(1, min(50, max_results))

        ua = sanitize_user_agent(
            data.get("userAgent") or data.get("user_agent") or env_user_agent
        )

        budget_usd = parse_optional_budget_usd(
            data.get("maxBudgetUsd", data.get("max_budget_usd"))
        )
        if budget_usd is None:
            cents_raw = data.get("maxBudgetCents", data.get("max_budget_cents"))
            if cents_raw is not None and not isinstance(cents_raw, bool):
                try:
                    cents_val = float(cents_raw)
                    if math.isfinite(cents_val) and cents_val > 0:
                        budget_usd = round(cents_val / 100.0, 6)
                except (TypeError, ValueError):
                    pass
        if budget_usd is None and env_max_charge_usd:
            budget_usd = parse_optional_budget_usd(env_max_charge_usd)

        return cls(
            targets=targets,
            include_dns_resolution=include_dns,
            include_rpki_and_prefixes=include_rpki,
            expiry_warning_days=expiry_warn,
            min_trust_score=min_score,
            require_dnssec=req_dnssec,
            require_rpki_valid=req_rpki,
            sort_by=sort_by,
            max_results=max_results,
            user_agent=ua,
            max_budget_usd=budget_usd,
        )


@dataclass
class DomainAsnRadarProfile:
    """Normalized Zero-PII RDAP, DNSSEC, ASN, RPKI & Brand/KYB Domain Trust profile."""

    target: str
    target_type: str
    rdap_authority_host: str = ""
    rdap_handle: str = ""
    network_name: str = ""
    registrar_name: str = ""
    registrar_iana_id: str = ""
    org_country: str = ""
    registered_at: str = ""
    expires_at: str = ""
    last_changed_at: str = ""
    registration_age_days: Optional[int] = None
    registration_age_years: Optional[float] = None
    expiry_countdown_days: Optional[int] = None
    expiry_status: str = "NOT_APPLICABLE"
    epp_status: List[str] = field(default_factory=list)
    transfer_lock_active: bool = False
    delete_lock_active: bool = False
    update_lock_active: bool = False
    nameservers: List[str] = field(default_factory=list)
    dnssec_delegation_signed: Optional[bool] = None
    dnssec_ad_validated: Optional[bool] = None
    dnssec_ds_count: int = 0
    dnssec_state: str = "UNKNOWN"
    ipv4_addresses: List[str] = field(default_factory=list)
    ipv6_addresses: List[str] = field(default_factory=list)
    mx_records: List[str] = field(default_factory=list)
    has_spf: bool = False
    has_dmarc: bool = False
    primary_ip: str = ""
    announced_prefix: str = ""
    primary_asn: Optional[int] = None
    asn_label: str = ""
    asn_holder: str = ""
    asn_country: str = ""
    asn_registry_block: str = ""
    rpki_status: str = "not_checked"
    rpki_roas_count: int = 0
    rpki_max_length: Optional[int] = None
    rpki_validator: str = ""
    asn_total_announced_prefixes: Optional[int] = None
    asn_ipv4_prefixes_count: Optional[int] = None
    asn_ipv6_prefixes_count: Optional[int] = None
    sample_announced_prefixes: List[str] = field(default_factory=list)
    trust_score: float = 0.0
    trust_tier: str = "TIER_4_HIGH_RISK"
    score_breakdown: Dict[str, float] = field(default_factory=dict)
    source_feeds: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        raw = asdict(self)
        raw["epp_status_label"] = ", ".join(self.epp_status)
        raw["nameservers_label"] = ", ".join(self.nameservers)
        raw["source_feeds_label"] = ", ".join(self.source_feeds)
        return scrub_pii_dict(raw)
