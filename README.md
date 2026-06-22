# AT&T IP Ownership Validator

Validate whether an IP address belongs to AT&T Inc. using multi-source RDAP correlation, heuristic scoring, and ASN fingerprinting.

Built for bug bounty hunters performing scope validation against AT&T's HackerOne program.

## Features

- **Multi-RIR RDAP Query Engine** — Queries ARIN, RIPE, APNIC, LACNIC, and AFRINIC in cascade until a response is found
- **Heuristic Scoring System** — 6 weighted signals + anti-signal for false positives
- **Intelligent Input Sanitization** — Extracts IPv4 from any format: `http://x:port/path`, `x:8080`, bare IP, etc.
- **Real-Time ASN Validation** — Cross-references ipinfo.io for ASN-level attribution
- **Entity Role Analysis** — Parses RDAP entities (registrant, admin, tech, abuse) for organization fingerprints
- **False Positive Mitigation** — Detects sub-allocations to third-party providers (NTT, Cogent, AWS, etc.) that parent under AT&T blocks
- **Interactive Loop** — Check multiple IPs in one session, type `q` to quit

## How It Works

The tool does **not** rely on a single data source — it correlates evidence from multiple layers:

```
                          ┌─ ARIN
                          ├─ RIPE
  User Input ──► Extract ─┼─ APNIC     ──► Score ──► Decision
                          ├─ LACNIC
                          └─ AFRINIC
                              │
                              ▼
                         ipinfo.io
```

### Scoring Signals (0–10 scale)

| Signal | Weight | Description |
|--------|--------|-------------|
| Net Name Heuristic | +2 | RDAP network name contains AT&T identifiers (attcorp, sbc, bellsouth) |
| Remarks Analysis | +3/‑2 | RDAP remarks field referencing internal AT&T infrastructure or @att.net abuse contact |
| Entity Fingerprint | +2 | RDAP organization entities matching known AT&T legal names |
| ASN Verification | +2 | ipinfo.io ASN matches AT&T's known autonomous systems (AS7018, AS797, AS2686, AS134536, etc.) |
| Abuse Contact | +2 | Abuse email resolves to @att.net or @intl.att.com |
| AT&T Entity Reference | +1 | Any RDAP entity handle or text references AT&T Inc. |
| **Anti‑Signal** | **–3** | Registrant/customer entity is a known third-party provider (negative penalty to eliminate false parent‑block matches) |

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
=== AT&T IP Checker ===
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

### Input Flexibility

Any format works — the extractor normalises automatically:

```
162.244.208.29           → cleaned
http://162.244.208.29/   → cleaned
162.244.208.29:19100     → cleaned
https://x.com/path?a=1   → cleaned
```

## Known AT&T ASNs

| ASN | Org |
|-----|-----|
| AS7018 | AT&T Services, Inc. |
| AS797  | AT&T Services, Inc. |
| AS2686 | AT&T Enterprises, LLC |
| AS134536 | AT&T NBE |
| AS6389 | AT&T Corp. |
| AS7132 | AT&T Internet Services |

## Use Case: Bug Bounty Scope Validation

AT&T's HackerOne program operates on a broad "Other Assets" model — all AT&T-owned/managed digital assets unless explicitly excluded. However, many IPs within AT&T's RIR allocations are **reassigned to downstream customers** (cloud providers, hosting companies, enterprise networks). Testing these as AT&T assets would be out of scope and could result in report dismissal.

This tool automates the distinction between:

- **AT&T-owned infrastructure** (internal networks, first-party services) → Probably in scope ✓
- **Customer-reassigned IPs** parented under AT&T blocks → Out of scope ✗

## Disclaimer

This tool provides **heuristic guidance only**. IP ownership is complex — always verify via direct RDAP query (`whois <ip>`) and consult the official bug bounty program scope before testing. The author is not responsible for misuse or scope violations.
