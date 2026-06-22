# AT&T IP Ownership Validator

Validate whether an IP address belongs to AT&T Inc. using multi-source RDAP correlation, heuristic scoring, ASN fingerprinting, and optional Shodan/CIRCL enrichment.

Built for bug bounty hunters performing scope validation against AT&T's HackerOne program.

## Features

- **Multi-RIR RDAP Query Engine** — Queries ARIN, RIPE, APNIC, LACNIC, and AFRINIC in cascade
- **Heuristic Scoring System** — 9 weighted signals + 2 anti-signals for false positive elimination
- **Intelligent Input Sanitization** — Extracts IPv4 from any format: `http://x:port/path`, `x:8080`, bare IP, etc.
- **Real-Time ASN Validation** — Cross-references ipinfo.io for ASN-level attribution
- **Entity Role Analysis** — Parses RDAP entities (registrant, admin, tech, abuse) for organization fingerprints
- **Passive DNS Enrichment** — Reverse DNS + CIRCL passive DNS history for domain-based signals
- **Optional Shodan Enrichment** — Hostname and org validation via Shodan API (set `SHODAN_API_KEY` env var)
- **False Positive Mitigation** — Detects sub-allocations to third-party providers (NTT, Cogent, Equinix, etc.) with anti-signal penalties
- **Interactive Loop** — Check multiple IPs in one session, type `q` to quit

## How It Works

The tool correlates evidence from multiple layers:

```
                          ┌─ ARIN
                          ├─ RIPE
  User Input ──► Extract ─┼─ APNIC     ──► Score ──► Decision
                          ├─ LACNIC
                          └─ AFRINIC
                              │
                              ▼
                         ipinfo.io
                         rDNS / CIRCL
                         Shodan (optional)
```

### Scoring Signals (0–10 scale)

| # | Signal | Weight | Description |
|---|--------|--------|-------------|
| 1 | Net Name Heuristic | +2 | RDAP network name contains AT&T identifiers (attcorp, sbc, bellsouth) |
| 2 | Remarks Analysis | +3/+2 | RDAP remarks referencing AT&T internal infra (+3) or @att.net abuse (+2) |
| 3 | Entity Fingerprint | +2 | RDAP org entities matching known AT&T legal names |
| 4 | ASN Verification | +2 | ipinfo.io ASN matches AT&T's known autonomous systems |
| 5 | Abuse Contact | +2 | Abuse email @att.net or @intl.att.com |
| 6 | AT&T Entity Text | +1 | Any RDAP entity handle/text references AT&T Inc. |
| 7 | Reverse DNS | +2 | rDNS hostname matches *.att.com, *.cricketwireless.com, etc. |
| 8 | CIRCL Passive DNS | +2 | Historical passive DNS records show AT&T domains |
| 9 | Shodan Enrichment | +2 | Shodan hostname or org field confirms AT&T |
| — | **Anti-signal (RDAP)** | **–3** | Registrant/customer is a known third-party provider |
| — | **Anti-signal (ipinfo)** | **–2** | ipinfo org is a known non-AT&T provider (skipped if "att" in org) |

**Threshold:** Score ≥ 4 → **AT&T-owned** | Score < 4 → **NOT AT&T**

## Installation

```bash
git clone https://github.com/burhan-aldeen/att-ip-checker.git
cd att-ip-checker
python3 att_ip_checker.py
```

No external dependencies — uses only Python 3 standard library.

## Usage

```bash
python3 att_ip_checker.py
```

```
========================================================
     AT&T IP Ownership Validator
     Multi-RIR RDAP | Heuristic Scoring | Enrichment
========================================================

Enter IP (or q to quit): 194.69.173.155

============================================================
  IP: 194.69.173.155
============================================================

  Network Name : GB-ATTCORP-NET
  Net Range    : 194.69.173.0 - 194.69.173.255
  Net Type     : ASSIGNED PA
  Country      : GB
  Parent Block : 194.69.168.0 - 194.69.176.255
  Remarks      : network of at&t corp-fa-internal commercial
  ipinfo AS    : AS134536 ATT NBE Equinix London

  Entities:
    [registrant] eu-ibm-nic-mnt
    [administrative, technical] mathew findley
    [abuse] abuse-c role peering@intl.att.com

  AT&T Score   : 9 / 10
  Reasons:
    - Net name 'gb-attcorp-net' looks AT&T
    - Remarks confirm AT&T internal network
    - ipinfo AS: as134536 att nbe equinix london
    - Abuse contact @att.net or @intl.att.com

============================================================
  [YES] This IP is AT&T-owned
============================================================
```

### Shodan Enrichment (Optional)

Set the `SHODAN_API_KEY` environment variable to enable Shodan hostname/org lookups:

```bash
# Linux/macOS
export SHODAN_API_KEY="your_key_here"
python3 att_ip_checker.py

# Windows PowerShell
$env:SHODAN_API_KEY="your_key_here"
python att_ip_checker.py
```

### Input Flexibility

Any format works — the extractor normalises automatically:

```
162.244.208.29           → cleaned
http://162.244.208.29/   → cleaned
162.244.208.29:19100     → cleaned
```

## Known AT&T ASNs

| ASN | Name | IPs |
|-----|------|-----|
| AS7018 | ATT-INTERNET4 (main backbone) | 92M+ |
| AS20057 | ATT-MOBILITY-LLC-AS20057 | 4M+ |
| AS6389 | BELLSOUTH-NET-BLK | 4.5M |
| AS14654 | WAYPORT (AT&T WiFi) | 1.6M |
| AS2686 | AT&T Enterprises, LLC | 1.3M |
| AS7287 | PBI-NET-BLK2 (Pacific Bell) | 451K |
| AS6431 | ATT-RESEARCH | 396K |
| AS2386 | INS-AS | 295K |
| AS4185 | ATTIS-ASN4185 | 199K |
| AS13979 | ATT-IPFR | 98K |
| AS4473 | ATTIS-ASN4473 | 78K |
| AS7132 | SBIS-AS (SBC legacy) | — |
| AS797 | AT&T Services, Inc. | — |
| AS134536 | ATT-NBE-GB (AT&T Japan/Intl) | — |
| AS6269 | ATT-INTERNET2 | — |
| AS6478 | ATT-INTERNET3 | — |

## Use Case: Bug Bounty Scope Validation

AT&T's HackerOne program operates on a broad "Other Assets" model — all AT&T-owned/managed digital assets unless explicitly excluded. However, many IPs within AT&T's RIR allocations are **reassigned to downstream customers** (cloud providers, hosting companies, enterprise networks). Testing these as AT&T assets would be out of scope and could result in report dismissal.

This tool automates the distinction between:

- **AT&T-owned infrastructure** (internal networks, first-party services) → Probably in scope ✓
- **Customer-reassigned IPs** parented under AT&T blocks → Out of scope ✗

## Disclaimer

This tool provides **heuristic guidance only**. IP ownership is complex — always verify via direct RDAP query (`whois <ip>`) and consult the official bug bounty program scope before testing. The author is not responsible for misuse or scope violations.
