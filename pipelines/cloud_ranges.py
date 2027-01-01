#!/usr/bin/env python3
"""Ingest self-published cloud / hosting provider IP ranges.

This is "Idea 1" of the incolumitas.com post "How to find out if an IP address
belongs to a Hosting / Cloud Provider?" and the published-ranges ingredient of
the ipapi.is hosting detection post. Providers that publish machine readable
ranges are loaded here; providers that do not (Hetzner, OVH, ...) are covered
by WHOIS/ASN classification and the hosting-detection algorithm.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    UA, db_connect, http_get, http_json, log, meta_set,
)

SCHEMA_V6 = """
CREATE TABLE IF NOT EXISTS cloud_ranges_v6(
  start TEXT, end TEXT, provider TEXT, domain TEXT, region TEXT, service TEXT,
  extra TEXT, source TEXT,
  PRIMARY KEY(start, end, provider)
) WITHOUT ROWID;
"""

PROVIDERS = {
    "Amazon AWS": "aws.amazon.com",
    "Google Cloud": "cloud.google.com",
    "Microsoft Azure": "azure.microsoft.com",
    "Oracle Cloud": "oracle.com",
    "Cloudflare": "cloudflare.com",
}


def insert_rows(con, v4rows, v6rows):
    if v4rows:
        con.executemany(
            """INSERT OR REPLACE INTO cloud_ranges(start,end,provider,domain,region,service,extra,source)
               VALUES(?,?,?,?,?,?,?,?)""", v4rows)
    if v6rows:
        con.executemany(
            """INSERT OR REPLACE INTO cloud_ranges_v6(start,end,provider,domain,region,service,extra,source)
               VALUES(?,?,?,?,?,?,?,?)""", v6rows)
    con.commit()


def parse_cidr(cidr: str):
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError:
        return None
    return net


def ingest_aws(con):
    log("AWS ip-ranges.json")
    d = http_json("https://ip-ranges.amazonaws.com/ip-ranges.json")
    v4, v6 = [], []
    for p in d.get("prefixes", []):
        net = parse_cidr(p.get("ip_prefix", ""))
        if not net:
            continue
        extra = json.dumps({"network_border_group": p.get("network_border_group")})
        v4.append((int(net.network_address), int(net.broadcast_address), "Amazon AWS", "aws.amazon.com",
                   p.get("region", ""), p.get("service", ""), extra, "aws-ip-ranges"))
    for p in d.get("ipv6_prefixes", []):
        net = parse_cidr(p.get("ipv6_prefix", ""))
        if not net:
            continue
        extra = json.dumps({"network_border_group": p.get("network_border_group")})
        v6.append((str(net.network_address), str(net.broadcast_address), "Amazon AWS", "aws.amazon.com",
                   p.get("region", ""), p.get("service", ""), extra, "aws-ip-ranges"))
    insert_rows(con, v4, v6)
    return len(v4), len(v6)


def ingest_gcp(con):
    log("GCP cloud.json / goog.json")
    v4, v6 = [], []
    d = http_json("https://www.gstatic.com/ipranges/cloud.json")
    for p in d.get("prefixes", []):
        cidr = p.get("ipv4Prefix") or p.get("ipv6Prefix")
        net = parse_cidr(cidr or "")
        if not net:
            continue
        row = (str(net.network_address) if net.version == 6 else int(net.network_address),
               str(net.broadcast_address) if net.version == 6 else int(net.broadcast_address),
               "Google Cloud", "cloud.google.com", p.get("scope", ""), p.get("service", ""), "", "gcp-cloud")
        (v4 if net.version == 4 else v6).append(row)
    d2 = http_json("https://www.gstatic.com/ipranges/goog.json")
    for p in d2.get("prefixes", []):
        cidr = p.get("ipv4Prefix") or p.get("ipv6Prefix")
        net = parse_cidr(cidr or "")
        if not net:
            continue
        row = (str(net.network_address) if net.version == 6 else int(net.network_address),
               str(net.broadcast_address) if net.version == 6 else int(net.broadcast_address),
               "Google", "google.com", p.get("scope", ""), "GOOGLE", "", "gcp-goog")
        (v4 if net.version == 4 else v6).append(row)
    insert_rows(con, v4, v6)
    return len(v4), len(v6)


def ingest_azure(con):
    log("Azure Service Tags")
    page_url = "https://www.microsoft.com/en-us/download/details.aspx?id=56519"
    html = http_get(page_url, headers={"User-Agent": UA + " (Windows NT 10.0; Win64; x64) Chrome/146"}, cache_key="azure_page").decode("utf-8", "replace")
    m = re.search(r"ServiceTags_Public_(\d{8})\.json", html)
    if not m:
        log("  could not find ServiceTags URL on download page")
        return 0, 0
    date = m.group(1)
    url = f"https://download.microsoft.com/download/7/1/D/71D86715-5596-4529-9B13-DA13A5DE5B63/ServiceTags_Public_{date}.json"
    log(f"  latest ServiceTags release {date}: {url}")
    d = http_json(url, cache_key=f"azure_{date}")
    v4, v6 = [], []
    for v in d.get("values", []):
        props = v.get("properties", {})
        name = v.get("name", "")
        region = props.get("region", "")
        svc = props.get("systemService", "") or name
        platform = props.get("platform", "")
        extra = json.dumps({"platform": platform, "systemService": svc, "regionId": props.get("regionId", 0),
                            "group": props.get("group", ""), "scope": props.get("scope", "")})
        for cidr in props.get("addressPrefixes", []):
            net = parse_cidr(cidr)
            if not net:
                continue
            row = (str(net.network_address) if net.version == 6 else int(net.network_address),
                   str(net.broadcast_address) if net.version == 6 else int(net.broadcast_address),
                   "Microsoft Azure", "azure.microsoft.com", region, svc, extra, f"azure-{date}")
            (v4 if net.version == 4 else v6).append(row)
    insert_rows(con, v4, v6)
    meta_set(con, "azure_release", date)
    return len(v4), len(v6)


def ingest_oracle(con):
    log("Oracle Cloud public_ip_ranges.json")
    d = http_json("https://docs.oracle.com/iaas/tools/public_ip_ranges.json")
    v4, v6 = [], []
    for region in d.get("regions", []):
        rname = region.get("region", "")
        for c in region.get("cidrs", []):
            net = parse_cidr(c.get("cidr", ""))
            if not net:
                continue
            extra = json.dumps({"tags": c.get("tags", [])})
            row = (str(net.network_address) if net.version == 6 else int(net.network_address),
                   str(net.broadcast_address) if net.version == 6 else int(net.broadcast_address),
                   "Oracle Cloud", "oracle.com", rname, ",".join(c.get("tags", [])), extra, "oracle")
            (v4 if net.version == 4 else v6).append(row)
    insert_rows(con, v4, v6)
    return len(v4), len(v6)


def ingest_cloudflare(con):
    log("Cloudflare ips-v4 / ips-v6")
    v4, v6 = [], []
    for line in http_get("https://www.cloudflare.com/ips-v4").decode().splitlines():
        net = parse_cidr(line)
        if net and net.version == 4:
            v4.append((int(net.network_address), int(net.broadcast_address), "Cloudflare", "cloudflare.com",
                       "", "CLOUDFLARE", "", "cloudflare-ips"))
    for line in http_get("https://www.cloudflare.com/ips-v6").decode().splitlines():
        net = parse_cidr(line)
        if net and net.version == 6:
            v6.append((str(net.network_address), str(net.broadcast_address), "Cloudflare", "cloudflare.com",
                       "", "CLOUDFLARE", "", "cloudflare-ips"))
    insert_rows(con, v4, v6)
    return len(v4), len(v6)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=None)
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    con = db_connect(args.db)
    con.executescript(SCHEMA_V6)
    stats = {}
    fns = {"aws": ingest_aws, "gcp": ingest_gcp, "azure": ingest_azure,
           "oracle": ingest_oracle, "cloudflare": ingest_cloudflare}
    for name, fn in fns.items():
        if args.only and name not in args.only.split(","):
            continue
        try:
            stats[name] = fn(con)
        except Exception as exc:  # noqa: BLE001
            log(f"  {name} failed: {exc}")
            stats[name] = str(exc)
    meta_set(con, "cloud_ranges_stats", stats)
    log("done", stats)
    con.close()


if __name__ == "__main__":
    main()
