import urllib.request
import json
import sys
import socket
import re

# AT&T known identifiers
ATT_ORGS = [
    "att corp", "att services", "att inc", "att mobility",
    "at&t corp", "at&t services", "at&t inc", "at&t mobility",
    "att enterprises", "at&t enterprises", "at&t internet",
    "cricket wireless", "sbc internet", "ameritech", "bellsouth",
    "southwestern bell", "pacific bell", "att global network"
]

ATT_ASNS = ["7018", "797", "6389", "7132", "2686", "134536", "20055", "166.25"]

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

    # ===== SCORE =====
    score = 0
    reasons = []
    all_entity_text = " ".join([e["text"] for e in entities]).lower()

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

    # Anti-signal: non-ATT registrant/customer found
    if non_att_found:
        kw, txt = non_att_found
        reasons.append(f"NON-ATT registrant detected: '{txt}'")
        if score >= 3:
            score -= 3
            reasons.append(f"-3 penalty for non-AT&T registrant ({kw})")
        else:
            score = 0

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
    print(r"""
     ╔══════════════════════════════════════════════════════╗
     ║           AT&T IP Ownership Validator               ║
     ║    Multi-RIR RDAP · Heuristic Scoring · ASN Map     ║
     ╚══════════════════════════════════════════════════════╝
    """)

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
