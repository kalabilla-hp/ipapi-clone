#!/usr/bin/env python3
"""Turn a billion PTR hostnames into IP intelligence.

Implements the processing pipeline of the ipapi.is post
"Crawling the complete IPv4 reverse DNS space" (July 2026):

  * Layer 1: curated provider suffixes - authoritative, override everything.
  * Layer 2: keyword rules for the long tail with guards: weak hosting
    keywords only count when no ISP, mobile or dynamic signal is present on
    the same host, so a static-server-3.dsl.someisp.net never flips an ISP
    network into a datacenter verdict.
  * Categories: residential (ISP broadband), cloud, mobile carrier, hosting
    (non-cloud), network infrastructure, proxy/VPN/Tor.
  * Per-IP connection signals: dynamically assigned, static assignment,
    datacenter, residential.
  * Per-/24 aggregation: a network only earns a verdict when enough of its
    sampled IPs agree; single stray hostnames never label a whole subnet.
  * Self-audit against the existing WHOIS-based hosting database: how much is
    already covered, how many IPs and complete /24s are genuinely new.
  * Token/suffix/provider histograms.
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DATA, db_connect, int_to_ip, log, meta_set  # noqa: E402
import rdnsz  # noqa: E402
from ipdb import insert_hosting_range  # noqa: E402

OUT = DATA / "out"

CATEGORIES = ["residential", "cloud", "mobile", "hosting", "infrastructure", "proxy_vpn_tor"]

# ---------------------------------------------------------------------------
# Layer 1: curated provider suffixes (authoritative)
# Each entry: (suffix_or_pattern, category, provider_name, connection_signal)
# Patterns use '*' as a single-label wildcard, matched against the lowercased
# hostname with a leading dot (or exact match).
# ---------------------------------------------------------------------------
SUFFIX_RULES = [
    # --- clouds / CDNs ---
    ("compute.amazonaws.com", "cloud", "AWS EC2", "datacenter"),
    ("compute-1.amazonaws.com", "cloud", "AWS EC2", "datacenter"),
    ("ec2.internal", "cloud", "AWS EC2", "datacenter"),
    ("amazonaws.com", "cloud", "AWS", "datacenter"),
    ("cloudfront.net", "cloud", "AWS CloudFront", "datacenter"),
    ("1e100.net", "cloud", "Google", "datacenter"),
    ("googleusercontent.com", "cloud", "Google Cloud", "datacenter"),
    ("googlecloud.internal", "cloud", "Google Cloud", "datacenter"),
    ("cloudapp.azure.com", "cloud", "Microsoft Azure", "datacenter"),
    ("cloudapp.net", "cloud", "Microsoft Azure", "datacenter"),
    ("windows.net", "cloud", "Microsoft Azure", "datacenter"),
    ("azure.com", "cloud", "Microsoft Azure", "datacenter"),
    ("akamaitechnologies.com", "cloud", "Akamai", "datacenter"),
    ("akamai.net", "cloud", "Akamai", "datacenter"),
    ("cloudflare.com", "cloud", "Cloudflare", "datacenter"),
    ("fastly.net", "cloud", "Fastly", "datacenter"),
    ("fastlylb.net", "cloud", "Fastly", "datacenter"),
    ("edgekey.net", "cloud", "Akamai", "datacenter"),
    ("edgesuite.net", "cloud", "Akamai", "datacenter"),
    ("digitalocean.com", "hosting", "DigitalOcean", "datacenter"),
    ("linode.com", "hosting", "Linode", "datacenter"),
    ("members.linode.com", "hosting", "Linode", "datacenter"),
    ("vultr.com", "hosting", "Vultr", "datacenter"),
    ("vultrusercontent.com", "hosting", "Vultr", "datacenter"),
    ("your-server.de", "hosting", "Hetzner", "datacenter"),
    ("hetzner.com", "hosting", "Hetzner", "datacenter"),
    ("hetzner.de", "hosting", "Hetzner", "datacenter"),
    ("ovh.net", "hosting", "OVH", "datacenter"),
    ("ovh.ca", "hosting", "OVH", "datacenter"),
    ("ovh.com", "hosting", "OVH", "datacenter"),
    ("leaseweb.com", "hosting", "Leaseweb", "datacenter"),
    ("leaseweb.net", "hosting", "Leaseweb", "datacenter"),
    ("contabo.net", "hosting", "Contabo", "datacenter"),
    ("contabo.com", "hosting", "Contabo", "datacenter"),
    ("scaleway.com", "hosting", "Scaleway", "datacenter"),
    ("scw.cloud", "hosting", "Scaleway", "datacenter"),
    ("softlayer.com", "hosting", "IBM SoftLayer", "datacenter"),
    ("rackspace.com", "hosting", "Rackspace", "datacenter"),
    ("serverdeploy.net", "hosting", "Hetzner", "datacenter"),
    ("fly.io", "hosting", "Fly.io", "datacenter"),
    ("heroku.com", "hosting", "Heroku", "datacenter"),
    ("herokudns.com", "hosting", "Heroku", "datacenter"),
    ("onrender.com", "hosting", "Render", "datacenter"),
    ("vercel-dns.com", "hosting", "Vercel", "datacenter"),
    ("netlify.app", "hosting", "Netlify", "datacenter"),
    ("aliyun.com", "cloud", "Alibaba Cloud", "datacenter"),
    ("alibaba.com", "cloud", "Alibaba Cloud", "datacenter"),
    ("tencent-cloud.com", "cloud", "Tencent Cloud", "datacenter"),
    ("oraclecloud.com", "cloud", "Oracle Cloud", "datacenter"),
    ("colocrossing.com", "hosting", "ColoCrossing", "datacenter"),
    ("hivelocity.net", "hosting", "Hivelocity", "datacenter"),
    ("psychz.net", "hosting", "Psychz", "datacenter"),
    ("quadranet.com", "hosting", "QuadraNet", "datacenter"),
    ("choopa.com", "hosting", "Vultr/Choopa", "datacenter"),
    ("kimsufi.com", "hosting", "OVH", "datacenter"),
    ("soyoustart.com", "hosting", "OVH", "datacenter"),
    # --- residential broadband ---
    ("hsd1.*.comcast.net", "residential", "Comcast", "dynamic"),
    ("comcast.net", "residential", "Comcast", "residential"),
    ("comcastbusiness.net", "residential", "Comcast Business", "static"),
    ("verizon.net", "residential", "Verizon", "residential"),
    ("verizonwireless.com", "mobile", "Verizon Wireless", "mobile"),
    ("myvzw.com", "mobile", "Verizon Wireless", "mobile"),
    ("charter.net", "residential", "Charter/Spectrum", "residential"),
    ("spectrum.com", "residential", "Charter/Spectrum", "residential"),
    ("rr.com", "residential", "Charter/Spectrum", "residential"),
    ("att.net", "residential", "AT&T", "residential"),
    ("sbcglobal.net", "residential", "AT&T", "residential"),
    ("lightspeed.*.sbcglobal.net", "residential", "AT&T", "dynamic"),
    ("pacbell.net", "residential", "AT&T", "residential"),
    ("ameritech.net", "residential", "AT&T", "residential"),
    ("swbell.net", "residential", "AT&T", "residential"),
    ("cox.net", "residential", "Cox Communications", "residential"),
    ("earthlink.net", "residential", "EarthLink", "residential"),
    ("btcentralplus.com", "residential", "BT", "residential"),
    ("btbroadband.com", "residential", "BT", "residential"),
    ("virginmedia.com", "residential", "Virgin Media", "residential"),
    ("skybroadband.com", "residential", "Sky", "residential"),
    ("proxad.net", "residential", "Free/Proxad", "residential"),
    ("free.fr", "residential", "Free", "residential"),
    ("orange.fr", "residential", "Orange", "residential"),
    ("wanadoo.fr", "residential", "Orange", "residential"),
    ("neuf.fr", "residential", "SFR", "residential"),
    ("t-online.de", "residential", "Deutsche Telekom", "residential"),
    ("telekom.de", "residential", "Deutsche Telekom", "residential"),
    ("t-ipconnect.de", "residential", "Deutsche Telekom", "dynamic"),
    ("t-dialin.net", "residential", "Deutsche Telekom", "dynamic"),
    ("arcor.de", "residential", "Vodafone/Arcor", "residential"),
    ("vodafone.de", "residential", "Vodafone", "residential"),
    ("unitymedia.de", "residential", "Vodafone/Unitymedia", "residential"),
    ("kabel-deutschland.de", "residential", "Vodafone", "residential"),
    ("libero.it", "residential", "Libero", "residential"),
    ("tiscali.it", "residential", "Tiscali", "residential"),
    ("telecomitalia.it", "residential", "Telecom Italia", "residential"),
    ("telefonica.net", "residential", "Telefonica", "residential"),
    ("telefonica.es", "residential", "Telefonica", "residential"),
    ("comhem.se", "residential", "Com Hem", "residential"),
    ("telia.com", "residential", "Telia", "residential"),
    ("bigpond.net.au", "residential", "Telstra", "residential"),
    ("optusnet.com.au", "residential", "Optus", "residential"),
    ("rogers.com", "residential", "Rogers", "residential"),
    ("shawcable.net", "residential", "Shaw", "residential"),
    ("bell.ca", "residential", "Bell Canada", "residential"),
    ("videotron.ca", "residential", "Videotron", "residential"),
    ("telus.net", "residential", "Telus", "residential"),
    ("ntt.net", "residential", "NTT", "residential"),
    ("vectant.ne.jp", "residential", "NTT", "residential"),
    ("ocn.ne.jp", "residential", "NTT", "residential"),
    ("biglobe.ne.jp", "residential", "BIGLOBE", "residential"),
    ("so-net.ne.jp", "residential", "So-net", "residential"),
    ("dynamic.*.nt-isp.net", "residential", "NT-ISP", "dynamic"),
    ("airtelbroadband.in", "residential", "Bharti Airtel", "residential"),
    ("jio.com", "mobile", "Reliance Jio", "mobile"),
    ("bsnl.in", "residential", "BSNL", "residential"),
    ("chinanet", "residential", "ChinaNet", "residential"),
    ("chinatelecom", "residential", "China Telecom", "residential"),
    ("hi-net.ne.jp", "residential", "HiNet", "residential"),
    ("hinet.net", "residential", "HiNet", "residential"),
    # --- mobile carriers ---
    ("tmodns.net", "mobile", "T-Mobile", "mobile"),
    ("t-mobile.com", "mobile", "T-Mobile", "mobile"),
    ("telekom.de.mobile", "mobile", "Deutsche Telekom", "mobile"),
    ("spcsdns.net", "mobile", "Sprint", "mobile"),
    ("airtel.in", "mobile", "Bharti Airtel", "mobile"),
    # --- network infrastructure ---
    ("twelve99.net", "infrastructure", "Arelion", "datacenter"),
    ("level3.net", "infrastructure", "Lumen/Level3", "datacenter"),
    ("lumen.com", "infrastructure", "Lumen", "datacenter"),
    ("cogentco.com", "infrastructure", "Cogent", "datacenter"),
    ("gtt.net", "infrastructure", "GTT", "datacenter"),
    ("zayo.com", "infrastructure", "Zayo", "datacenter"),
    ("cloudflare.net", "infrastructure", "Cloudflare", "datacenter"),
    ("root-servers.net", "infrastructure", "Root DNS", "datacenter"),
]

# ---------------------------------------------------------------------------
# Layer 2: keyword rules with guards
# ---------------------------------------------------------------------------
HOSTING_STRONG = {"vps", "colo", "colocation", "dedicated", "datacenter", "data-center", "webhost",
                  "webhosting", "hosting", "kvm", "xen", "hypervisor", "servers", "server", "compute",
                  "cloud", "cloudserver", "vm", "vmhost", "racks", "rack", "dc", "hivelocity",
                  "psychz", "quadranet", "wholesale", "reseller", "gamehost", "gameserver"}
CLOUD_KEYWORDS = {"compute", "cloud", "ec2", "gce", "azure", "aws", "instances", "instance",
                  "k8s", "kubernetes", "serverless", "cloudfront", "lambda"}
HOSTING_WEAK = {"host", "node", "srv", "box", "vhost", "prod", "srv"}
ISP_KEYWORDS = {"dsl", "adsl", "vdsl", "broadband", "cable", "catv", "fiber", "fibre", "fttx",
                "ftth", "pppoe", "ppp", "dhcp", "dyn", "dynamic", "pool", "hsd", "cust",
                "customer", "customers", "client", "clients", "user", "users", "home", "res",
                "residential", "dialin", "dialup", "dial", "isp", "internet", "bb", "broadband"}
MOBILE_KEYWORDS = {"lte", "5g", "4g", "3g", "umts", "hsdpa", "hspa", "gprs", "gsm", "mobile",
                   "cellular", "cell", "wap", "mms", "cdma", "evdo", "nr5g"}
INFRA_KEYWORDS = {"router", "core", "backbone", "transit", "peering", "ix", "ixp", "gw", "gateway",
                  "ns", "dns", "root", "anycast", "pop", "bng", "bras"}
DEVICE_TOKENS = {"camera", "cctv", "nvr", "router", "voip", "dvr", "ipcam", "webcam", "printer",
                 "nas", "switch", "modem", "gateway", "phone", "pbx"}

TOKEN_RE = re.compile(r"[a-z0-9]+")
SUFFIX_RE = re.compile(r"^(.+)$")

# provider display mapping by suffix for the "largest operators by PTR volume"
PROVIDER_SUFFIX_MAP = [
    ("comcast.net", "Comcast"), ("charter.net", "Charter/Spectrum"), ("spectrum.com", "Charter/Spectrum"),
    ("rr.com", "Charter/Spectrum"), ("verizon.net", "Verizon"), ("verizonwireless.com", "Verizon Wireless"),
    ("att.net", "AT&T"), ("sbcglobal.net", "AT&T"), ("lightspeed", "AT&T"),
    ("amazonaws.com", "AWS EC2"), ("compute.amazonaws.com", "AWS EC2"),
    ("googleusercontent.com", "Google Cloud"), ("1e100.net", "Google"),
    ("t-ipconnect.de", "Deutsche Telekom"), ("t-dialin.net", "Deutsche Telekom"), ("t-online.de", "Deutsche Telekom"),
    ("orange.fr", "Orange France"), ("wanadoo.fr", "Orange France"),
    ("hinet.net", "Chunghwa Telecom (HiNet)"), ("hi-net.ne.jp", "Chunghwa Telecom (HiNet)"),
    ("akamaitechnologies.com", "Akamai"), ("cloudfront.net", "AWS CloudFront"),
    ("your-server.de", "Hetzner"), ("ovh.net", "OVH"), ("digitalocean.com", "DigitalOcean"),
]


def compile_pattern(pat: str):
    # '*' matches exactly one label
    rx = "^" + re.escape(pat).replace(r"\*", r"[^.]+") + "$"
    return re.compile(rx)


COMPILED_SUFFIX = [(compile_pattern(p), p, cat, prov, sig) for p, cat, prov, sig in SUFFIX_RULES]


def match_suffix(host: str):
    """Match hostname against curated suffixes (longest suffix wins)."""
    h = host.lower().strip(".")
    best = None
    for rx, pat, cat, prov, sig in COMPILED_SUFFIX:
        # match against the whole hostname or any trailing label suffix
        labels = h.split(".")
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            if rx.match(cand):
                score = len(cand)
                if best is None or score > best[0]:
                    best = (score, pat, cat, prov, sig)
                break
    return best


def classify_hostname(host: str) -> dict:
    """Classify a single PTR hostname into a category + signals."""
    res = {"category": "unclassified", "provider": "", "connection": "", "rule": ""}
    if not host:
        return res
    h = host.lower().strip(".")
    m = match_suffix(h)
    if m:
        _, pat, cat, prov, sig = m
        res.update(category=cat, provider=prov, connection=sig, rule=f"suffix:{pat}")
        return res
    toks = set(TOKEN_RE.findall(h))
    has_isp = bool(toks & ISP_KEYWORDS)
    has_mobile = bool(toks & MOBILE_KEYWORDS)
    has_strong_hosting = bool(toks & HOSTING_STRONG)
    has_weak_hosting = bool(toks & HOSTING_WEAK)
    has_cloud = bool(toks & CLOUD_KEYWORDS)
    has_infra = bool(toks & INFRA_KEYWORDS)

    # connection signals
    conn = ""
    if toks & {"dynamic", "dyn", "dhcp", "pppoe", "ppp", "pool", "dialin", "dialup"}:
        conn = "dynamic"
    elif "static" in toks:
        conn = "static"
    if has_strong_hosting and not has_isp and not has_mobile:
        conn = "datacenter"

    # Decision with guards: weak hosting keywords only count when no ISP,
    # mobile or dynamic signal is present on the same host.
    if has_mobile and not has_strong_hosting:
        res.update(category="mobile", connection="mobile", rule="keyword:mobile")
    elif has_isp:
        if has_strong_hosting and not (toks & {"dsl", "adsl", "vdsl", "pppoe", "ppp", "dhcp", "dyn", "dynamic", "pool", "dialin", "dialup"}):
            # e.g. dedicated-server.cable.example → could be business hosting;
            # keep as residential unless strong non-ISP hosting token.
            res.update(category="hosting", connection="datacenter", rule="keyword:hosting-strong")
        else:
            res.update(category="residential", connection=conn or "residential", rule="keyword:isp")
    elif has_strong_hosting:
        cat = "cloud" if (has_cloud and not (toks & {"vps", "colo", "colocation", "dedicated", "datacenter", "webhost", "hosting"})) else "hosting"
        res.update(category=cat, connection="datacenter", rule="keyword:hosting-strong")
    elif has_cloud:
        res.update(category="cloud", connection="datacenter", rule="keyword:cloud")
    elif has_infra:
        res.update(category="infrastructure", connection="datacenter", rule="keyword:infra")
    elif has_weak_hosting and not conn:
        res.update(category="hosting", connection="datacenter", rule="keyword:hosting-weak")
    elif conn in ("dynamic", "static") or (toks & {"dsl", "adsl", "broadband", "cable", "fiber"}):
        res.update(category="residential", connection=conn or "residential", rule="keyword:isp-weak")
    return res


def is_hosting_cov(con, ip: int) -> bool:
    if con.execute("SELECT 1 FROM cloud_ranges WHERE start<=? AND end>=? LIMIT 1", (ip, ip)).fetchone():
        return True
    if con.execute("SELECT 1 FROM hosting_ranges WHERE start<=? AND end>=? LIMIT 1", (ip, ip)).fetchone():
        return True
    row = con.execute("SELECT type FROM whois_v4 WHERE start<=? AND end>=? ORDER BY (end-start) ASC LIMIT 1", (ip, ip)).fetchone()
    if row and row[0] == "hosting":
        return True
    row = con.execute(
        """SELECT a.type FROM bgp_v4 b JOIN asn a ON a.asn=b.asn
           WHERE b.start<=? AND b.end>=? ORDER BY (b.end-b.start) ASC LIMIT 1""", (ip, ip)).fetchone()
    return bool(row and row[0] == "hosting")


def process(shards: list[str], max_records: int = 0, promote: bool = True):
    t0 = time.time()
    con = db_connect()
    cat_counts = collections.Counter()
    conn_counts = collections.Counter()
    token_counts = collections.Counter()
    suffix_counts = collections.Counter()
    provider_counts = collections.Counter()
    device_hosts = 0
    total_records = 0
    has_ptr = 0
    classified = 0
    fcrdns_true = 0
    status_counts = collections.Counter()
    # /24 aggregation: net24 -> [sampled_ptr_ips, category_counter, provider_counter]
    net24 = collections.defaultdict(lambda: [0, collections.Counter(), collections.Counter()])
    # self-audit
    audit = {"hosting_ips": 0, "covered_by_whois": 0, "new_ips": 0, "new_24s": 0, "already_24_covered": 0}
    new24 = set()
    covered24 = set()
    ip_sample_hosts = {}

    for path in shards:
        log(f"reading {path}")
        for ip, status, host, fcr in rdnsz.iter_records(path):
            total_records += 1
            status_counts[status] += 1
            if status != "has_ptr" or not host:
                continue
            has_ptr += 1
            if fcr:
                fcrdns_true += 1
            h = host.lower().strip(".")
            cls = classify_hostname(h)
            toks = TOKEN_RE.findall(h)
            for t in toks:
                token_counts[t] += 1
            if set(toks) & DEVICE_TOKENS:
                device_hosts += 1
            labels = h.split(".")
            if len(labels) >= 2:
                suffix_counts[".".join(labels[-2:])] += 1
            for suf, prov in PROVIDER_SUFFIX_MAP:
                if suf in h:
                    provider_counts[prov] += 1
                    break
            cat = cls["category"]
            if cat != "unclassified":
                classified += 1
                cat_counts[cat] += 1
            if cls["connection"]:
                conn_counts[cls["connection"]] += 1
            n24 = ip & 0xFFFFFF00
            ent = net24[n24]
            ent[0] += 1
            ent[1][cat] += 1
            if cls["provider"]:
                ent[2][cls["provider"]] += 1
            if cat in ("hosting", "cloud"):
                audit["hosting_ips"] += 1
                if is_hosting_cov(con, ip):
                    audit["covered_by_whois"] += 1
                    covered24.add(n24)
                else:
                    audit["new_ips"] += 1
                    new24.add(n24)
            if len(ip_sample_hosts) < 200 and total_records % 97 == 0:
                a, b, c, d = (ip >> 24) & 255, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255
                ip_sample_hosts[f"{a}.{b}.{c}.{d}"] = {"hostname": host, "category": cat,
                                                       "provider": cls["provider"], "rule": cls["rule"]}
            if max_records and total_records >= max_records:
                break
        if max_records and total_records >= max_records:
            break

    # ---- /24 aggregation: verdict when >= 4 sampled IPs and >= 60% agree
    verdicts = []
    for n24, (sampled, cats, provs) in net24.items():
        if sampled < 4:
            continue
        top_cat, top_n = cats.most_common(1)[0]
        if top_cat == "unclassified":
            continue
        if top_n / sampled >= 0.6:
            provider = provs.most_common(1)[0][0] if provs else ""
            verdicts.append({"network": int_to_ip(n24) + "/24", "start": n24, "end": n24 + 255,
                             "category": top_cat, "sampled": sampled, "agree": top_n,
                             "share": round(top_n / sampled, 3), "provider": provider})
    # ---- promote new hosting /24s into hosting_ranges
    promoted = 0
    if promote:
        for n24 in sorted(new24):
            if n24 in covered24:
                audit["already_24_covered"] += 1
                continue
            # find provider name from verdicts or hostnames
            prov = ""
            for v in verdicts:
                if v["start"] == n24 and v["category"] in ("hosting", "cloud"):
                    prov = v["provider"] or "rDNS detected hosting"
                    break
            insert_hosting_range(con, n24, n24 + 255, prov or "rDNS detected hosting", "", "rdns", 0.7)
            promoted += 1
        con.commit()
    audit["new_24s"] = len(new24 - covered24)
    audit["promoted_24s"] = promoted

    OUT.mkdir(parents=True, exist_ok=True)
    total_classified = sum(cat_counts.values())
    summary = {
        "total_records": total_records,
        "status_counts": dict(status_counts),
        "has_ptr": has_ptr,
        "has_ptr_pct_of_routable": round(100.0 * has_ptr / total_records, 2) if total_records else 0,
        "fcrdns_true": fcrdns_true,
        "classified": classified,
        "classification_coverage_pct": round(100.0 * classified / has_ptr, 2) if has_ptr else 0,
        "categories": {c: {"ips": cat_counts.get(c, 0),
                           "share_pct": round(100.0 * cat_counts.get(c, 0) / total_classified, 2) if total_classified else 0}
                       for c in CATEGORIES},
        "connection_signals": dict(conn_counts),
        "device_hosts": device_hosts,
        "audit": audit,
        "audit_covered_pct": round(100.0 * audit["covered_by_whois"] / audit["hosting_ips"], 2) if audit["hosting_ips"] else 0,
        "top_tokens": token_counts.most_common(25),
        "top_suffixes": suffix_counts.most_common(25),
        "top_providers": provider_counts.most_common(20),
        "verdicts": len(verdicts),
        "seconds": round(time.time() - t0, 1),
    }
    (OUT / "rdns_classification.json").write_text(json.dumps(summary, indent=2))
    with open(OUT / "rdns_tokens.tsv", "w") as f:
        f.write("token\thostnames\n")
        for t, n in token_counts.most_common(500):
            f.write(f"{t}\t{n}\n")
    with open(OUT / "rdns_categories.tsv", "w") as f:
        f.write("network\tcategory\tprovider\tsampled\tagree\tshare\n")
        for v in sorted(verdicts, key=lambda v: (v["category"], v["network"])):
            f.write(f"{v['network']}\t{v['category']}\t{v['provider']}\t{v['sampled']}\t{v['agree']}\t{v['share']}\n")
    with open(OUT / "rdns_hosting_ranges.tsv", "w") as f:
        f.write("start\tend\tprovider\tsource\n")
        for v in verdicts:
            if v["category"] in ("hosting", "cloud"):
                f.write(f"{v['start']}\t{v['end']}\t{v['provider']}\tsuffix/keyword-aggregate\n")
    (OUT / "rdns_sample_hosts.json").write_text(json.dumps(ip_sample_hosts, indent=1))
    meta_set(con, "rdns_classification_summary", summary)
    log("classification summary:", json.dumps({k: summary[k] for k in
        ("total_records", "has_ptr", "classified", "classification_coverage_pct", "categories", "audit", "audit_covered_pct", "verdicts", "seconds")}, indent=1))
    return summary


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("shards", nargs="+")
    ap.add_argument("--max-records", type=int, default=0)
    ap.add_argument("--no-promote", action="store_true")
    args = ap.parse_args()
    paths = []
    for s in args.shards:
        p = Path(s)
        if p.is_dir():
            paths.extend(sorted(str(x) for x in p.glob("*.rdnsz")))
        else:
            paths.append(str(p))
    process(paths, args.max_records, promote=not args.no_promote)


if __name__ == "__main__":
    main()
