# Official IANA/RIR RDAP + RIPEstat ASN/RPKI & DNS Radar MCP

Query strictly official unauthenticated public JSON APIs (**IANA/RIR RDAP** via `rdap.org` / Verisign / ARIN / RIPE / APNIC, **RIPEstat** `network-info` / `rpki-validation` / `announced-prefixes` / `as-overview`, and **Google Public DNS** `dns.google/resolve`) with **Zero scraping**, **Zero CAPTCHA**, **DNS-pinned HTTPS SSRF protection**, and **Zero-PII scrubbing** — packaged as an **Apify Store Actor (Pay-Per-Event)**, zero-dependency Python CLI, and **Hosted/Stdio Model Context Protocol (MCP) Server** (`uvx` zero-clone ready).

> **Run 24×7 Hosted or Upgrade Your Workflow:**
> - **Run Hosted on Apify Store / Cloud MCP:** [Apify Store (`devpulse_labs/rdap-asn-bgp-whois-radar-mcp`)](https://apify.com/devpulse_labs/rdap-asn-bgp-whois-radar-mcp) · [One-Click Hosted MCP (`mcp.apify.com`)](https://mcp.apify.com/?actors=devpulse_labs/rdap-asn-bgp-whois-radar-mcp) · [GitHub Source](https://github.com/allengoldon/rdap-asn-bgp-whois-radar-mcp)
> - **Need Audit-Ready White-Label Domain KYB & SOC 2 Compliance Dossiers?** → [**DevSecOps & Vendor KYB Evidence Pack ($29 Solo / $59 Team)**](https://havsoul.gumroad.com/l/devsecops-evidence-pack) · [**Live White-Label Dossier Preview (`Cmd/Ctrl+P` → PDF)**](https://allengoldon.github.io/previews/devsecops-compliance-dossier.html)
> - **Get All 10+ Engineering, GEO, DevSecOps & MCP Kits (Save 60%+):** → [**DevPulse All-Access Bundle ($99 Solo / $149 Team)**](https://havsoul.gumroad.com/l/devpulse-all-access-bundle)
> - **Enforce Automated GitHub CI/CD PR Blocking Gates:** → [**DevPulse AI-Ready PR Gate (GitHub Marketplace)**](https://github.com/marketplace/actions/devpulse-ai-ready-pr-gate)

Built for **KYB/vendor risk analysts, brand-protection teams, SecOps/NetOps engineers, and autonomous diligence agents** needing verified domain registration age, expiry countdown, registrar & EPP lock posture, DNSSEC/RPKI validation state, ASN holder & BGP prefix announcements, and a deterministic **0–100 Brand/KYB Domain Trust Score**.

---

## Official Public JSON Endpoints Queried (Zero Keys, Zero Scraping)

Every run queries strictly official unauthenticated public JSON APIs:

- `https://rdap.org/domain/{domain}` & `https://rdap.org/ip/{ip}` (& `/autnum/{asn}`), following RIR redirects strictly within the allowlisted authorities (`rdap.verisign.com`, `rdap.arin.net`, `rdap.ripe.net`, `rdap.apnic.net`)
- `https://stat.ripe.net/data/network-info/data.json` (IP-to-ASN & announced prefix mapping)
- `https://stat.ripe.net/data/rpki-validation/data.json` (ROA RPKI validity state: `valid` / `invalid` / `unknown`)
- `https://stat.ripe.net/data/announced-prefixes/data.json` (ASN total IPv4/IPv6 announced prefixes & samples)
- `https://stat.ripe.net/data/as-overview/data.json` (ASN holder organization & registry allocation block)
- `https://dns.google/resolve` (`A`, `AAAA`, `NS`, `MX`, `TXT` SPF/DMARC, and DNSSEC `AD` validation)

---

## 0–100 Brand / KYB Domain & Network Trust Scoring Pillars

1. **Registration Maturity & Lifecycle (`0–30` pts):** Domain/IP registration age in days/years (`0–20`) and expiry countdown runway (`0–10`, flagging `EXPIRED`, `CRITICAL_EXPIRY`, `EXPIRING_SOON`, or `HEALTHY`).
2. **Registry Lock & EPP Governance (`0–20` pts):** Verified registrar organization & IANA ID (`0–6`) and active EPP transfer/delete/update locks (`0–14`).
3. **DNS, DNSSEC & Email Auth Posture (`0–25` pts):** DNSSEC `delegationSigned` + `AD` validation (`0–10`), redundant nameservers & A/AAAA resolution (`0–8`), and SPF / DMARC / MX configuration (`0–7`).
4. **BGP Routing, ASN & RPKI Integrity (`0–25` pts):** RIPEstat RPKI ROA validation (`valid` = `15` pts, `unknown` = `6` pts, `invalid` = `0` pts), verified ASN holder (`0–6`), and BGP prefix announcement footprint (`0–4`).

Tier classifications: `TIER_1_TRUSTED` (`>= 80`), `TIER_2_ESTABLISHED` (`>= 60`), `TIER_3_CAUTION` (`>= 40`), `TIER_4_HIGH_RISK` (`< 40`).

---

## Security & Zero-PII Compliance by Design

- **DNS-Pinned HTTPS SSRF Allowlist:** Strictly enforces `https://` on port `443` and restricts requests exclusively to `rdap.org`, `rdap.verisign.com`, `rdap.arin.net`, `rdap.ripe.net`, `rdap.apnic.net`, `stat.ripe.net`, and `dns.google`. Targets must be public non-private domains, public IPs, or public ASNs — loopback, RFC 1918 private networks, CGNAT (`100.64.0.0/10`), link-local, cloud IMDS (`169.254.169.254`, `fd00:ec2::254`), obfuscated IP literals, single-label internal hostnames, path traversal, and off-allowlist redirects are blocked.
- **32 MiB Bounded Reads:** Enforces a strict `32 MiB` ceiling on both raw HTTP streams and gzip/deflate decompression.
- **Graceful Non-Bypass Handling:** Honors `Retry-After` headers with exponential backoff on HTTP `429`/`5xx`, and cleanly records HTTP `401`/`403`/`404`/`410` or off-allowlist redirects in `feeds_status` without attempting bypasses.
- **Zero-PII Scrubbing:** Never emits individual registrant names, personal emails, street addresses, or phone numbers — emits registrar/organization/country/dates/EPP/DNSSEC/ASN/RPKI telemetry only, with recursive PII key & regex scrubbing across all outputs.

---

## Pay-Per-Event (PPE) Pricing

| Event Name | Description | Unit Price (USD) |
| --- | --- | ---: |
| `actor-start` | Charged once per Actor run initialization | `$0.005` |
| `rdap-asn-query` | Charged per official RDAP / RIPEstat / Google DNS API query | `$0.005` |
| `domain-asn-record-emitted` | Charged per Zero-PII RDAP & ASN trust profile emitted | `$0.002` |

---

## Output Artifacts

1. **Apify Dataset (`items`):** Normalized Zero-PII RDAP, ASN, RPKI, DNSSEC & Brand/KYB trust JSON profiles.
2. **Key-Value Store `OUTPUT`:** Full JSON summary report with `feeds_status`, `blocked_targets`, `tier_counts`, PPE `billing`, and `profiles`.
3. **Key-Value Store `RDAP_ASN_BRIEF.md`:** Executive Markdown brief with Brand/KYB trust ranking and BGP prefix/RPKI infrastructure posture tables.

---

## Local CLI & Zero-Clone `uvx` Usage

No third-party dependencies are required for CLI or MCP server mode (Python 3.9+ standard library only).

```bash
# Run zero-clone via uvx directly from GitHub
uvx --from git+https://github.com/allengoldon/rdap-asn-bgp-whois-radar-mcp \
  rdap-asn-bgp-whois-radar-mcp --targets example.com,cloudflare.com,1.1.1.1 --format markdown

# Local CLI run exporting JSON + RDAP_ASN_BRIEF.md
python3 -B -m src.main \
  --targets example.com,cloudflare.com,1.1.1.1 \
  --output-json ./out/rdap_asn.json \
  --output-md ./out/RDAP_ASN_BRIEF.md
```

---

## MCP Server Integration (Stdio & Hosted HTTP)

Start over stdio:

```bash
python3 -B -m src.main --mcp
```

Or via zero-clone `uvx` in Claude Desktop / Cursor / Windsurf:

```json
{
  "mcpServers": {
    "rdap-asn-bgp-whois-radar": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/allengoldon/rdap-asn-bgp-whois-radar-mcp",
        "rdap-asn-bgp-whois-radar-mcp",
        "--mcp"
      ]
    }
  }
}
```

Or start Hosted JSON-RPC 2.0 HTTP mode (`/mcp` and `/health`):

```bash
python3 -B -m src.main --mcp-http --http-host 127.0.0.1 --http-port 8080
```

### Exposed MCP Tools & Resources

- **Tools:** `analyze_rdap_asn_targets`, `inspect_domain_kyb_trust`, `inspect_ip_or_asn_rpki`, `get_rdap_asn_brief`, `list_rdap_asn_sources`
- **Resources:** `rdap-radar://sources`, `rdap-radar://pricing`
