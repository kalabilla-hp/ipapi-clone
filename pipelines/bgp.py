#!/usr/bin/env python3
"""BGP routing table ingestion (IP -> origin ASN, ASN -> prefixes).

Data source: APNIC's BGP routing table analysis (thyme.apnic.net), the same
three-file recipe described in Nikolai Tschacher's incolumitas.com post
"How to find the ASN for any IP Address?" (July 2022):
  1. IPv4 prefixes and their origin ASNs   -> bgp.ipv4
  2. IPv6 prefixes and their origin ASNs   -> bgp.ipv6
  3. ASN descriptions                      -> data-ASnet (ingested in whois_bulk.py)
"""
from __future__ import annotations

import argparse
import ipaddress
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import db_connect, iter_gz_url, log, meta_set  # noqa: E402

BGP_V4 = "https://thyme.apnic.net/current/bgp.ipv4"
BGP_V6 = "https://thyme.apnic.net/current/bgp.ipv6"

LINE_RE = re.compile(r"^\s*[A-Za-z>*=]*\s+(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}|[0-9a-fA-F:]+/\d{1,3})\s+\S+\s+(.*)$")


def origin_asn(path_field: str) -> int | None:
    """Origin ASN is the last AS in the AS_PATH (before the origin code i/e/?)."""
    toks = path_field.split()
    if not toks:
        return None
    # drop trailing origin code
    while toks and toks[-1] in ("i", "e", "?", "I", "E"):
        toks.pop()
    if not toks:
        return None
    last = toks[-1]
    if last.startswith("{") and last.endswith("}"):
        nums = [x for x in re.split(r"[{},]", last) if x.strip().isdigit()]
        return int(nums[0]) if nums else None
    if last.isdigit():
        return int(last)
    # AS set with spaces inside braces e.g. "{123 456}"
    m = re.findall(r"\d+", last)
    return int(m[-1]) if m else None


def ingest(con, version: int = 4, limit: int = 0):
    url = BGP_V4 if version == 4 else BGP_V6
    log(f"streaming {url}")
    table = "bgp_v4" if version == 4 else "bgp_v6"
    rows = []
    n = 0
    for line in iter_gz_url(url):
        if not line or line.startswith((" ", "Network", "BGP", "#")):
            # some lines start with spaces before the prefix; handle via regex
            pass
        m = LINE_RE.match(line)
        if not m:
            continue
        prefix, rest = m.group(1), m.group(2)
        asn = origin_asn(rest)
        if not asn:
            continue
        try:
            net = ipaddress.ip_network(prefix, strict=False)
        except ValueError:
            continue
        if net.version != version:
            continue
        if version == 4:
            rows.append((int(net.network_address), int(net.broadcast_address), str(net), asn))
        else:
            rows.append((str(net.network_address), str(net.broadcast_address), str(net), asn))
        n += 1
        if len(rows) >= 10000:
            con.executemany(f"INSERT OR REPLACE INTO {table} VALUES(?,?,?,?)", rows)
            rows = []
            log(f"  {table}: {n} prefixes")
        if limit and n >= limit:
            break
    if rows:
        con.executemany(f"INSERT OR REPLACE INTO {table} VALUES(?,?,?,?)", rows)
    con.commit()
    # Mark observed origin ASNs as active.
    if version == 4:
        con.execute("UPDATE asn SET active=1 WHERE asn IN (SELECT DISTINCT asn FROM bgp_v4)")
        # Ensure every origin ASN has a row even if the RIR dumps lacked it.
        con.execute("INSERT OR IGNORE INTO asn(asn,active) SELECT DISTINCT asn,1 FROM bgp_v4")
    con.commit()
    meta_set(con, f"bgp_v{version}_count", n)
    log(f"done {table}: {n} prefixes")
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", type=int, default=0, help="4, 6 or 0 for both")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--db", default=None)
    args = ap.parse_args()
    con = db_connect(args.db)
    t0 = time.time()
    if args.version in (0, 4):
        ingest(con, 4, args.limit)
    if args.version in (0, 6):
        ingest(con, 6, args.limit)
    log("bgp total", round(time.time() - t0, 1), "s")
    con.close()


if __name__ == "__main__":
    main()
