import urllib.request
import json
import sys
import socket
import re
import os

# AT&T known identifiers
ATT_ORGS = [
    "att corp", "att services", "att inc", "att mobility",
    "at&t corp", "at&t services", "at&t inc", "at&t mobility",
    "att enterprises", "at&t enterprises", "at&t internet",
    "cricket wireless", "sbc internet", "ameritech", "bellsouth",
    "southwestern bell", "pacific bell", "att global network"
]

ATT_ASNS = [
    "7018",     # ATT-INTERNET4 – main backbone, 92M+ IPs
    "797",      # AT&T Services, Inc.
    "2686",     # AT&T Enterprises, LLC – 1.3M IPs
    "6389",     # BELLSOUTH-NET-BLK – 4.5M IPs
    "20057",    # ATT-MOBILITY-LLC-AS20057 – AT&T Mobility, 4M+ IPs
    "14654",    # WAYPORT – AT&T WiFi, 1.6M IPs
    "7132",     # SBIS-AS – SBC legacy
    "7287",     # PBI-NET-BLK2 – Pacific Bell legacy, 451K IPs
    "4185",     # ATTIS-ASN4185 – 199K IPs
    "6431",     # ATT-RESEARCH – 396K IPs
    "2386",     # INS-AS – 295K IPs
    "13979",    # ATT-IPFR – 98K IPs
    "4473",     # ATTIS-ASN4473 – 78K IPs
    "134536",   # ATT-NBE-GB – AT&T Japan/International (APNIC)
    "6269",     # ATT-INTERNET2
    "6478",     # ATT-INTERNET3
]

# Keywords that mean NOT AT&T (known hosting/cloud companies)
NON_ATT_KEYWORDS = [
    "amazon", "google cloud", "microsoft azure", "digitalocean", "ovh",
    "hetzner", "linode", "vultr", "akamai", "cloudflare", "fastly",
    "leaseweb", "cogent", "ntt america", "gtt", "lumen", "zayo",
    "equinix", "internet utilities", "dedicatednodes", "netutils",
    "abuseradar", "godaddy", "namecheap", "hostinger", "contabo"
]

def rdap_query(ip):
    servers = [
        "https://rdap.arin.net/registry/ip/",
        "https://rdap.db.ripe.net/ip/",
        "https://rdap.apnic.net/ip/",
        "https://rdap.lacnic.net/rdap/ip/",
        "https://rdap.afrinic.net/rdap/ip/",
    ]
    for base in servers:
        try:
            req = urllib.request.Request(
                f"{base}{ip}",
                headers={"Accept": "application/json"}
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError:
            continue
        except Exception:
            continue
    return None

def extract_text(vcard_array):
    text = ""
    for item in vcard_array[1]:
        if item[0] == "fn":
            text += item[3] + " "
        if item[0] == "org":
            text += item[3] + " "
        if item[0] == "adr" and isinstance(item[3], str):
            text += item[3] + " "
        if item[0] == "email" and isinstance(item[3], str):
            text += item[3] + " "
    return text.lower()

def get_entities_info(data):
    entities = []
    for ent in data.get("entities", []):
        info = {"handle": ent.get("handle", ""), "roles": ent.get("roles", []), "text": ""}
        if "vcardArray" in ent:
            info["text"] = extract_text(ent["vcardArray"])
        entities.append(info)
    return entities

def ipinfo_query(ip):
    try:
        req = urllib.request.Request(f"https://ipinfo.io/{ip}/json")
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())
    except:
        return {}

def passive_dns_query(ip):
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return [hostname.lower()]
    except:
        return []

def circl_passive_dns(ip):
    try:
        req = urllib.request.Request(
            f"https://www.circl.lu/pdns/query/{ip}",
            headers={"Accept": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
            return list(set(r["rrname"].rstrip(".").lower() for r in data if "rrname" in r))
    except:
        return []

def shodan_query(ip):
    key = os.environ.get("SHODAN_API_KEY", "")
    if not key:
        return {}
    try:
        req = urllib.request.Request(
            f"https://api.shodan.io/shodan/host/{ip}?key={key}"
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())
    except:
        return {}

def check(ip):
    print(f"\n{'='*60}")
    print(f"  IP: {ip}")    
    print(f"{'='*60}")

    data = rdap_query(ip)
    if not data:
        print("  [!] No RDAP data found")
        return False

    name = data.get("name", "").lower()
    remarks = " ".join(
        r.get("description", [""])[0] for r in data.get("remarks", [])
        if r.get("description")
    ).lower()

    entities = get_entities_info(data)
    net_type = data.get("type", "").upper()
    parent = data.get("parentHandle", "")

    # ipinfo
    iinfo = ipinfo_query(ip)
    org_ipinfo = iinfo.get("org", "").lower()

    # Enrichment sources
    rdns_names = passive_dns_query(ip)
    circl_names = circl_passive_dns(ip)
    shodan_data = shodan_query(ip)

    # ===== SCORE =====
    score = 0
    reasons = []
    all_entity_text = " ".join([e["text"] for e in entities]).lower()

    ATT_DOMAINS = ["att.com", "cricketwireless.com", "bellsouth.com", "sbc.com",
                   "ameritech.com", "pacbell.com", "swbell.com", "att.net",
                   "firstnet.com", "currently.com"]

    # Check for KNOWN NON-ATT entity as registrant/customer (strong negative)
    non_att_found = None
    for e in entities:
        txt = e["text"].lower()
        for kw in NON_ATT_KEYWORDS:
            if kw in txt and ("registrant" in e["roles"] or "customer" in e["roles"]):
                non_att_found = (kw, txt[:80])
                break

    # Signal 1: Net name contains AT&T indicator
    if any(kw in name for kw in ["att", "attcorp", "sbc", "bellsouth", "cingular", "ameritech"]):
        score += 2
        reasons.append(f"Net name '{name}' looks AT&T")

    # Signal 2: Remarks mention AT&T internally
    if "at&t corp" in remarks or "att corp" in remarks:
        score += 3
        reasons.append("Remarks confirm AT&T internal network")
    if "abuse@att.net" in remarks or "postmaster@att.net" in remarks:
        score += 2
        reasons.append("Remarks reference att.net abuse contact")

    # Signal 3: Org text matches AT&T
    if any(kw in all_entity_text for kw in ATT_ORGS):
        score += 2
        reasons.append("Entity org matches AT&T")

    # Signal 4: ipinfo ASN belongs to AT&T
    if any(f"as{asn}" in org_ipinfo for asn in ATT_ASNS) or "att" in org_ipinfo:
        score += 2
        reasons.append(f"ipinfo AS: {org_ipinfo}")

    # Signal 5: Abuse email @att.net or @intl.att.com
    if any("abuse@att.net" in e["text"] or "peering@intl.att.com" in e["text"] for e in entities):
        score += 2
        reasons.append("Abuse contact @att.net or @intl.att.com")

    # Signal 6: Check if there is an AT&T-specific entity
    for e in entities:
        txt = e["text"].lower()
        if "at&t" in txt or "att " in txt or "sbc" in txt:
            score += 1
            reasons.append(f"Entity '{e['handle']}' references AT&T")
            break

    # Signal 7: Reverse DNS hostname matches AT&T
    for name in rdns_names:
        if any(d in name for d in ATT_DOMAINS):
            score += 2
            reasons.append(f"rDNS resolves to AT&T domain: {name}")
            break

    # Signal 8: CIRCL passive DNS shows AT&T domains
    for cname in circl_names:
        if any(d in cname for d in ATT_DOMAINS):
            score += 2
            reasons.append(f"Passive DNS history shows AT&T domain: {cname}")
            break

    # Signal 9: Shodan hostnames or org confirm AT&T
    if shodan_data:
        shodan_hostnames = shodan_data.get("hostnames", [])
        for hn in shodan_hostnames:
            hn_lower = hn.lower()
            if any(d in hn_lower for d in ATT_DOMAINS):
                score += 2
                reasons.append(f"Shodan hostname matches AT&T: {hn}")
                break
        shodan_org = shodan_data.get("org", "").lower()
        if "att" in shodan_org:
            score += 2
            reasons.append(f"Shodan org: {shodan_org}")

    # Anti-signal: non-ATT registrant/customer found
    if non_att_found:
        kw, txt = non_att_found
        reasons.append(f"NON-ATT registrant detected: '{txt}'")
        if score >= 3:
            score -= 3
            reasons.append(f"-3 penalty for non-AT&T registrant ({kw})")
        else:
            score = 0

    # Anti-signal: ipinfo org is a known non-AT&T provider (e.g., NTT, Cogent, etc.)
    # Only applies if "att" is NOT in the org string (AT&T IPs in carrier-neutral data centers
    # often mention the DC provider in their name, e.g. "ATT NBE Equinix London")
    ipinfo_non_att = None
    if "att" not in org_ipinfo:
        for kw in NON_ATT_KEYWORDS:
            if kw in org_ipinfo:
                ipinfo_non_att = kw
                break
    if ipinfo_non_att:
        reasons.append(f"-2 penalty: ipinfo org is {org_ipinfo.strip()} ({ipinfo_non_att})")
        score = max(0, score - 2)

    # Display results
    print(f"\n  Network Name : {data.get('name', 'N/A')}")
    print(f"  Net Range    : {data.get('startAddress', 'N/A')} - {data.get('endAddress', 'N/A')}")
    print(f"  Net Type     : {net_type}")
    print(f"  Country      : {data.get('country', 'N/A')}")
    print(f"  Parent Block : {parent}")
    if data.get("remarks"):
        print(f"  Remarks      : {remarks[:150]}")
    if iinfo.get("org"):
        print(f"  ipinfo AS    : {iinfo['org']}")

    print(f"\n  Entities:")
    for e in entities:
        role_str = ", ".join(e["roles"])
        txt = e["text"][:120].replace("\n", " ")
        print(f"    [{role_str}] {txt}")

    if rdns_names:
        print(f"  rDNS         : {rdns_names[0]}")
    if circl_names:
        print(f"  PDNS history : {len(circl_names)} records")
    if shodan_data and shodan_data.get("hostnames"):
        print(f"  Shodan host  : {', '.join(shodan_data['hostnames'][:3])}")

    print(f"\n  AT&T Score   : {score} / 10")
    print(f"  Reasons:")
    for r in reasons:
        print(f"    - {r}")

    # Final determination
    is_att = score >= 4
    print(f"\n{'='*60}")
    if is_att:
        print(f"  [YES] This IP is AT&T-owned")
    else:
        print(f"  [NO] This IP is NOT AT&T-owned")
    print(f"{'='*60}\n")

    return is_att

def extract_ip(raw):
    raw = raw.strip()
    # Match any IPv4 in the input (ignores http://, port, paths, etc.)
    m = re.search(r'\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b', raw)
    if m:
        candidate = m.group(1)
        try:
            socket.inet_aton(candidate)
            return candidate
        except socket.error:
            return None
    return None

def banner():
    print()
    print("=" * 56)
    print("     AT&T IP Ownership Validator")
    print("     Multi-RIR RDAP | Heuristic Scoring | Enrichment")
    print("=" * 56)
    print()

if __name__ == "__main__":
    banner()
    while True:
        raw = input("Enter IP (or q to quit): ").strip()
        if raw.lower() in ["q", "quit", "exit", ""]:
            print("bye")
            break
        ip = extract_ip(raw)
        if not ip:
            print(f"  [!] No valid IP found in: {raw}")
            continue
        if ip != raw:
            print(f"  [*] Extracted IP: {ip}")
        check(ip)
