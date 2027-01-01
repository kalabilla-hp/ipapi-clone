#!/usr/bin/env python3
"""Abuser score computation (ipapi.is post "Introducing the Abuser Score").

Formulas implemented exactly as documented:
  company.abuser_score = abusive IPs / total IPs in the organisation's network
  asn.abuser_score     = abusive IPs / total IPs in all IPv4 routes of the ASN

Score labels:
  Very High  > 20%
  High       3% .. 20%
  Elevated   0.85% .. 3%
  Low        0.05% .. 0.85%
  Very Low   < 0.05%
Formatted as "0.4883 (Very High)".

Abusive IPs come from independent public threat-intelligence feeds (FireHOL
blocklist-ipsets netsets). The same feeds provide is_abuser and the abuser
object's source_count / total_sources.
"""
from __future__ import annotations

import argparse
import bisect
import ipaddress
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    DATA, db_connect, ip_to_int, label_abuser_score, log, meta_set,
)

OUT_DIR = DATA / "out"
BASE = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/"

# Independent threat-intelligence feeds used for abuse scoring / is_abuser.
ABUSE_FEEDS = [
    "firehol_level1", "firehol_level2", "firehol_level3",
    "firehol_abusers_1d", "firehol_abusers_30d",
    "dshield", "dshield_1d", "dshield_7d", "dshield_30d",
    "spamhaus_drop", "spamhaus_edrop", "iblocklist_spamhaus_drop",
    "et_dshield", "et_spamhaus", "et_block",
    "iblocklist_ciarmy_malicious", "iblocklist_abuse_palevo", "iblocklist_abuse_spyeye",
    "iblocklist_abuse_zeus", "iblocklist_cruzit_web_attacks", "iblocklist_malc0de",
    "iblocklist_onion_router", "iblocklist_pedophiles", "iblocklist_yoyo_adservers",
    "stopforumspam_toxic",
]
# Public open-proxy lists used for is_proxy.
PROXY_FEEDS = ["firehol_proxies", "firehol_anonymous"]

SCHEMA = """
CREATE TABLE IF NOT EXISTS abuse_ranges(start INTEGER, end INTEGER, feed TEXT, PRIMARY KEY(start,end,feed)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS proxy_ranges(start INTEGER, end INTEGER, feed TEXT, PRIMARY KEY(start,end,feed)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS abuse_feeds(feed TEXT PRIMARY KEY, lines INTEGER, ts INTEGER);
CREATE TABLE IF NOT EXISTS abuse_intervals(start INTEGER PRIMARY KEY, end INTEGER, sources INTEGER, feeds TEXT) WITHOUT ROWID;
"""


def parse_netset(text: str):
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        tok = line.split()[0]
        if "/" in tok:
            try:
                n = ipaddress.ip_network(tok, strict=False)
            except ValueError:
                continue
            if n.version != 4:
                continue
            yield int(n.network_address), int(n.broadcast_address)
        else:
            try:
                v = ip_to_int(tok)
            except ValueError:
                continue
            yield v, v


def ingest_feeds(con, feeds=None, table="abuse_ranges", limit_bytes: int = 0):
    feeds = feeds or ABUSE_FEEDS
    import urllib.request
    from common import UA
    now = int(time.time())
    for feed in feeds:
        url = f"{BASE}{feed}.netset"
        log(f"feed {feed}")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            with urllib.request.urlopen(req, timeout=120) as resp:
                raw = resp.read(limit_bytes) if limit_bytes else resp.read()
            text = raw.decode("utf-8", "replace")
        except Exception as exc:  # noqa: BLE001
            log(f"  feed {feed} failed: {exc}")
            continue
        con.execute(f"DELETE FROM {table} WHERE feed=?", (feed,))
        batch = []
        n = 0
        for s, e in parse_netset(text):
            batch.append((s, e, feed)); n += 1
            if len(batch) >= 20000:
                con.executemany(f"INSERT OR IGNORE INTO {table} VALUES(?,?,?)", batch); batch = []
        if batch:
            con.executemany(f"INSERT OR IGNORE INTO {table} VALUES(?,?,?)", batch)
        con.execute("INSERT INTO abuse_feeds(feed,lines,ts) VALUES(?,?,?) ON CONFLICT(feed) DO UPDATE SET lines=excluded.lines, ts=excluded.ts",
                    (feed, n, now))
        con.commit()
        log(f"  {feed}: {n} nets")
    meta_set(con, f"{table}_feed_count", con.execute("SELECT COUNT(*) FROM abuse_feeds").fetchone()[0])


def build_intervals(con, table="abuse_ranges", target="abuse_intervals"):
    """Merge ranges across feeds into disjoint intervals with source counts."""
    rows = con.execute(f"SELECT start,end,feed FROM {table}").fetchall()
    events = []
    for s, e, feed in rows:
        events.append((s, 1, feed))
        events.append((e + 1, -1, feed))
    events.sort(key=lambda x: (x[0], -x[1]))
    merged = []
    active: dict[str, int] = {}
    prev_pos = None
    for pos, delta, feed in events:
        if active and prev_pos is not None and pos > prev_pos:
            merged.append((prev_pos, pos - 1, len(active), ",".join(sorted(active))))
        if delta == 1:
            active[feed] = active.get(feed, 0) + 1
        else:
            active[feed] = active.get(feed, 0) - 1
            if active[feed] <= 0:
                active.pop(feed, None)
        prev_pos = pos
    # coalesce adjacent intervals with identical feed sets
    out = []
    for s, e, nsrc, feeds in merged:
        if out and out[-1][1] + 1 == s and out[-1][3] == feeds:
            out[-1] = (out[-1][0], e, nsrc, feeds)
        else:
            out.append((s, e, nsrc, feeds))
    con.execute(f"DELETE FROM {target}")
    con.executemany(f"INSERT INTO {target}(start,end,sources,feeds) VALUES(?,?,?,?)", out)
    con.commit()
    log(f"{target}: {len(out)} merged intervals from {len(rows)} feed ranges")
    return out


def overlap_total(intervals_starts, intervals_ends, intervals_src, a: int, b: int) -> tuple[int, int]:
    """Total abusive addresses and weighted source hits in [a,b]."""
    if not intervals_starts or a > b:
        return 0, 0
    i = bisect.bisect_left(intervals_ends, a)  # first interval whose end >= a (ends are sorted)
    # intervals_ends is sorted since intervals are disjoint
    total = 0
    src_sum = 0
    n = len(intervals_starts)
    while i < n and intervals_starts[i] <= b:
        s = max(a, intervals_starts[i]); e = min(b, intervals_ends[i])
        if s <= e:
            cnt = e - s + 1
            total += cnt
            src_sum += cnt * intervals_src[i]
        i += 1
    return total, src_sum


def compute_scores(con):
    t0 = time.time()
    intervals = build_intervals(con, "abuse_ranges", "abuse_intervals")
    starts = [x[0] for x in intervals]
    ends = [x[1] for x in intervals]
    srcs = [x[2] for x in intervals]

    # ---- company (WHOIS network) abuser scores
    log("computing company abuser scores")
    upd = []
    n_scored = 0
    cur_start = -1
    while True:
        chunk = con.execute(
            "SELECT start,end FROM whois_v4 WHERE start>? ORDER BY start LIMIT 50000", (cur_start,)).fetchall()
        if not chunk:
            break
        cur_start = chunk[-1][0]
        for s, e in chunk:
            ab, _ = overlap_total(starts, ends, srcs, s, e)
            size = e - s + 1
            score = ab / size if size > 0 else 0.0
            upd.append((round(score, 6), label_abuser_score(score), s, e))
            n_scored += 1
        con.executemany("UPDATE whois_v4 SET abuser_score=?, abuser_label=? WHERE start=? AND end=?", upd)
        upd = []
        if len(chunk) < 50000:
            break
    con.commit()
    log(f"  company scores for {n_scored} networks in {time.time()-t0:.1f}s")

    # ---- ASN abuser scores over all IPv4 routes of the ASN
    log("computing ASN abuser scores")
    asn_routes: dict[int, set[tuple[int, int]]] = {}
    for s, e, asn in con.execute("SELECT start,end,asn FROM bgp_v4"):
        asn_routes.setdefault(asn, set()).add((s, e))
    asn_upd = []
    for asn, routes in asn_routes.items():
        total_ips = 0
        abusive = 0
        for s, e in routes:
            total_ips += e - s + 1
            ab, _ = overlap_total(starts, ends, srcs, s, e)
            abusive += ab
        score = abusive / total_ips if total_ips > 0 else 0.0
        asn_upd.append((round(score, 6), label_abuser_score(score), asn))
    con.executemany("UPDATE asn SET abuser_score=?, abuser_label=? WHERE asn=?", asn_upd)
    con.commit()
    log(f"  ASN scores for {len(asn_upd)} ASNs")

    # ---- published top lists
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with open(OUT_DIR / "most_abusive_networks.tsv", "w") as f:
        f.write("start\tend\tnetwork\tcompany\tdomain\tcountry\tabuser_score\tlabel\tabusive_ips\tips\n")
        for s, e, name, domain, country, score, label in con.execute(
            """SELECT start,end,name,domain,country,abuser_score,abuser_label FROM whois_v4
               WHERE name!='' AND (end-start+1)>=256 ORDER BY abuser_score DESC, (end-start) ASC LIMIT 500"""):
            ab, _ = overlap_total(starts, ends, srcs, s, e)
            f.write(f"{s}\t{e}\t{ipaddress.IPv4Address(s)} - {ipaddress.IPv4Address(e)}\t{name}\t{domain or ''}\t{country or ''}\t{score:.4f}\t{label}\t{ab}\t{e-s+1}\n")
    with open(OUT_DIR / "most_abusive_asn.tsv", "w") as f:
        f.write("asn\torg\tdomain\tcountry\ttype\tabuser_score\tlabel\tprefixes\n")
        for asn, org, domain, country, typ, score, label, n in con.execute(
            """SELECT a.asn,a.org,a.domain,a.country,a.type,a.abuser_score,a.abuser_label,
                      (SELECT COUNT(*) FROM bgp_v4 b WHERE b.asn=a.asn)
               FROM asn a WHERE a.active=1 AND a.abuser_score IS NOT NULL
               ORDER BY a.abuser_score DESC LIMIT 500"""):
            f.write(f"AS{asn}\t{org or ''}\t{domain or ''}\t{country or ''}\t{typ or ''}\t{score:.4f}\t{label}\t{n}\n")
    total_feeds = len(ABUSE_FEEDS)
    meta_set(con, "abuser_total_sources", total_feeds)
    stats = {"company_networks": n_scored, "asns": len(asn_upd), "abuse_intervals": len(intervals),
             "total_sources": total_feeds, "seconds": round(time.time() - t0, 1)}
    meta_set(con, "abuser_stats", stats)
    log("done", stats)
    return stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=None)
    ap.add_argument("--ingest-only", action="store_true")
    ap.add_argument("--skip-ingest", action="store_true")
    ap.add_argument("--with-proxies", action="store_true")
    args = ap.parse_args()
    con = db_connect(args.db)
    con.executescript(SCHEMA)
    if not args.skip_ingest:
        ingest_feeds(con)
        if args.with_proxies:
            ingest_feeds(con, feeds=PROXY_FEEDS, table="proxy_ranges")
    if not args.ingest_only:
        compute_scores(con)
    con.close()


if __name__ == "__main__":
    main()
