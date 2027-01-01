#!/usr/bin/env python3
"""Enrich and package the ipdb database + published dataset exports.

  * company.type / company.domain / asn.type / asn.domain classification
    (hosting, isp, education, government, banking, business)
  * hosting_ranges built from published cloud ranges + WHOIS/ASN hosting orgs
  * exports consumed by the static site and the API:
      data/out/stats.json, hosting_providers.json, vpn_exit_nodes.json,
      abuser top lists, rDNS/geo study results
  * a compact, committable sample database (data/ipdb.sqlite.gz) so the API
    server can be run straight from the repository
"""
from __future__ import annotations

import argparse
import collections
import gzip
import ipaddress
import json
import random
import shutil
import sqlite3
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    DATA, classify_org_type, db_connect, ip_to_int, log,
    meta_get, meta_set, norm_name, pick_org_domain, range_to_cidrs,
)
from ipdb import insert_hosting_range  # noqa: E402

OUT = DATA / "out"


def enrich_whois(con):
    """Classify organisation type + domain for every WHOIS network and ASN."""
    t0 = time.time()
    org_cache = {row[0]: (row[1], row[2]) for row in con.execute("SELECT name_norm,type,domain FROM org_types")}
    # Pre-classify distinct organisation names (far fewer than networks).
    names = [r[0] for r in con.execute("SELECT DISTINCT name FROM whois_v4 WHERE name!=''")]
    type_by_name = {}
    for nm in names:
        key = norm_name(nm)
        if key in org_cache:
            type_by_name[nm] = org_cache[key]
        else:
            typ, score = classify_org_type(nm)
            type_by_name[nm] = (typ, "")
    log(f"enrich: classified {len(names)} distinct WHOIS org names")
    n_enriched = 0
    cur_start = -1
    while True:
        chunk = con.execute(
            "SELECT start,end,name,domain,abuse_email,raw FROM whois_v4 WHERE start>? ORDER BY start LIMIT 50000",
            (cur_start,)).fetchall()
        if not chunk:
            break
        cur_start = chunk[-1][0]
        upd = []
        for s, e, name, domain, abuse, raw in chunk:
            if not name:
                typ = "business"
                dom = domain or pick_org_domain({"abuse_email": abuse, "raw": raw})
            else:
                typ, dom = type_by_name.get(name, ("business", ""))
                if not dom:
                    dom = domain or pick_org_domain({"abuse_email": abuse, "raw": raw})
            upd.append((typ, dom, s, e))
            n_enriched += 1
        con.executemany("UPDATE whois_v4 SET type=?, domain=? WHERE start=? AND end=?", upd)
        con.commit()
        if len(chunk) < 50000:
            break
    log(f"enrich: types+domains for {n_enriched} networks")

    # ASNs
    asn_rows = con.execute("SELECT asn,org,descr,abuse,domain FROM asn").fetchall()
    upd = []
    for asn, org, descr, abuse, domain in asn_rows:
        text = org or descr or ""
        typ, _ = classify_org_type(text, domain or "", descr or "")
        dom = domain or pick_org_domain({"abuse_email": abuse or "", "raw": descr or ""})
        upd.append((typ, dom, asn))
    con.executemany("UPDATE asn SET type=?, domain=? WHERE asn=?", upd)
    con.commit()
    log(f"enrich: whois+asn types in {time.time()-t0:.1f}s")

    # hosting_ranges from published cloud ranges
    cloud = con.execute(
        """SELECT start,end,provider,domain,region,service,extra FROM cloud_ranges
           WHERE provider IN ('Amazon AWS','Google Cloud','Microsoft Azure','Oracle Cloud','Cloudflare','Google')""").fetchall()
    for s, e, prov, dom, region, service, extra in cloud:
        insert_hosting_range(con, s, e, prov, dom, "cloud-published", 1.0)
    # hosting_ranges from WHOIS orgs classified as hosting (non-cloud providers)
    rows = con.execute("SELECT start,end,name,domain,country FROM whois_v4 WHERE type='hosting' AND name!=''").fetchall()
    for s, e, name, dom, country in rows:
        insert_hosting_range(con, s, e, name, dom, "whois-classified", 0.85)
    con.commit()
    n = con.execute("SELECT COUNT(*) FROM hosting_ranges").fetchone()[0]
    log(f"enrich: hosting_ranges now {n} rows")
    return n


def export_stats(con):
    OUT.mkdir(parents=True, exist_ok=True)
    def count(sql):
        return con.execute(sql).fetchone()[0]
    stats = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "whois_v4": count("SELECT COUNT(*) FROM whois_v4"),
        "whois_v4_named": count("SELECT COUNT(*) FROM whois_v4 WHERE name!=''"),
        "whois_v6": count("SELECT COUNT(*) FROM whois_v6"),
        "asn": count("SELECT COUNT(*) FROM asn"),
        "asn_active": count("SELECT COUNT(*) FROM asn WHERE active=1"),
        "bgp_v4_prefixes": count("SELECT COUNT(*) FROM bgp_v4"),
        "bgp_v6_prefixes": count("SELECT COUNT(*) FROM bgp_v6"),
        "cloud_ranges": count("SELECT COUNT(*) FROM cloud_ranges"),
        "hosting_ranges": count("SELECT COUNT(*) FROM hosting_ranges"),
        "abuse_intervals": count("SELECT COUNT(*) FROM abuse_intervals") if count("SELECT COUNT(*) FROM sqlite_master WHERE name='abuse_intervals'") else 0,
        "tor_exits": count("SELECT COUNT(*) FROM tor_exits"),
        "vpn_exits": count("SELECT COUNT(*) FROM vpn_exits"),
        "geo_networks": count("SELECT COUNT(*) FROM geo_networks"),
        "rdnz_rules": count("SELECT COUNT(*) FROM rdnz_rules"),
        "org_types": count("SELECT COUNT(*) FROM org_types"),
        "whois_by_rir": dict(con.execute("SELECT rir, COUNT(*) FROM whois_v4 GROUP BY rir").fetchall()),
        "org_type_counts": dict(con.execute("SELECT type, COUNT(*) FROM whois_v4 WHERE name!='' GROUP BY type").fetchall()),
        "asn_type_counts": dict(con.execute("SELECT type, COUNT(*) FROM asn WHERE type IS NOT NULL GROUP BY type").fetchall()),
        "meta": {k: meta_get(con, k) for k in (
            "whois_bulk_stats", "whois_scrape_stats", "cloud_ranges_stats", "hosting_step3_stats",
            "hosting_step6_stats", "abuser_stats", "rdns_classification_summary", "rdns_purity_stats",
            "rdns_geo_stats", "tor_ingest_stats") if meta_get(con, k) is not None},
    }
    (OUT / "stats.json").write_text(json.dumps(stats, indent=2))
    log("stats exported")
    return stats


def export_hosting_providers(con):
    """Hosting providers table (name, domain, IP count, ranges, source)."""
    agg = collections.defaultdict(lambda: {"provider": "", "domain": "", "ips": 0, "ranges": 0, "sources": set()})
    for prov, dom, s, e, src in con.execute("SELECT provider, domain, start, end, source FROM hosting_ranges"):
        ent = agg[prov]
        ent["provider"] = prov
        ent["domain"] = ent["domain"] or (dom or "")
        ent["ips"] += e - s + 1
        ent["ranges"] += 1
        ent["sources"].add(src)
    rows = sorted(agg.values(), key=lambda x: -x["ips"])
    for r in rows:
        r["sources"] = sorted(r["sources"])
    (OUT / "hosting_providers.json").write_text(json.dumps(rows[:5000], indent=1))
    with open(OUT / "hosting_providers.tsv", "w") as f:
        f.write("provider\tdomain\tip_count\trange_count\tsources\n")
        for r in rows:
            f.write(f"{r['provider']}\t{r['domain']}\t{r['ips']}\t{r['ranges']}\t{','.join(r['sources'])}\n")
    log(f"hosting providers: {len(rows)}")
    return len(rows)


def export_vpn_nodes(con):
    rows = con.execute(
        """SELECT start,end,service,url,type,last_seen,region,country_code,city,lat,lon,hostname
           FROM vpn_exits ORDER BY service, start""").fetchall()
    out = []
    for r in rows:
        out.append({"ip": str(ipaddress.IPv4Address(r[0])) if r[0] == r[1] else f"{ipaddress.IPv4Address(r[0])}-{ipaddress.IPv4Address(r[1])}",
                    "service": r[2], "url": r[3], "type": r[4], "last_seen": r[5], "region": r[6],
                    "country_code": r[7], "city": r[8], "latitude": r[9], "longitude": r[10], "hostname": r[11]})
    (OUT / "vpn_exit_nodes.json").write_text(json.dumps(out[:20000], indent=1))
    tor = con.execute("SELECT ip, nickname, country, is_exit FROM tor_exits LIMIT 20000").fetchall()
    (OUT / "tor_exits.json").write_text(json.dumps(
        [{"ip": str(ipaddress.IPv4Address(t[0])), "nickname": t[1], "country": t[2], "is_exit": bool(t[3])} for t in tor], indent=1))
    log(f"vpn exits: {len(rows)}, tor: {len(tor)}")
    return len(rows)


def export_rdns_sample(con, rdns_paths: list[str], max_rows: int = 50000):
    """Load a sample of crawled PTR records into the rdns table for the API."""
    import rdnsz
    con.execute("DELETE FROM rdns")
    batch = []
    n = 0
    for p in rdns_paths:
        for ip, status, host, fcr in rdnsz.iter_records(p):
            batch.append((ip, status, host, int(fcr), int(time.time()), int(time.time())))
            n += 1
            if len(batch) >= 5000:
                con.executemany("INSERT OR REPLACE INTO rdns VALUES(?,?,?,?,?,?)", batch)
                batch = []
            if n >= max_rows:
                break
        if n >= max_rows:
            break
    if batch:
        con.executemany("INSERT OR REPLACE INTO rdns VALUES(?,?,?,?,?,?)", batch)
    con.commit()
    log(f"rdns sample loaded: {n}")
    return n


def make_sample_db(src_path: Path, dst_path: Path, seed: int = 7):
    """Create a compact committable copy of the database."""
    rng = random.Random(seed)
    if dst_path.exists():
        dst_path.unlink()
    src = sqlite3.connect(str(src_path))
    dst = sqlite3.connect(str(dst_path))
    src.backup(dst)  # start from full schema + small tables
    # Trim large tables: keep all small RIR rows and a random sample of the rest.
    keep = []
    for start, end, rir, name in src.execute("SELECT start,end,rir,name FROM whois_v4"):
        if rir in ("AFRINIC", "LACNIC") and name:
            keep.append((start, end, rir))
        elif rng.random() < 0.02:
            keep.append((start, end, rir))
    if len(keep) < 100:
        keep += [(r[0], r[1], r[2]) for r in src.execute("SELECT start,end,rir FROM whois_v4 LIMIT 5000")]
    log(f"sample db: keeping {len(keep)} whois_v4 rows")
    dst.execute("CREATE TEMP TABLE keep_whois(start INTEGER, end INTEGER, rir TEXT, PRIMARY KEY(start,end,rir)) WITHOUT ROWID")
    dst.executemany("INSERT OR IGNORE INTO keep_whois VALUES(?,?,?)", keep)
    dst.execute("CREATE INDEX IF NOT EXISTS temp.idx_keep_whois ON keep_whois(start,end,rir)")
    dst.execute("DELETE FROM whois_v4 WHERE NOT EXISTS (SELECT 1 FROM keep_whois k WHERE k.start=whois_v4.start AND k.end=whois_v4.end AND k.rir=whois_v4.rir)")
    dst.commit()
    # Keep BGP full only if not too large; sample otherwise.
    bgp_n = dst.execute("SELECT COUNT(*) FROM bgp_v4").fetchone()[0]
    if bgp_n > 250000:
        dst.execute("CREATE TEMP TABLE keep_bgp(start INTEGER, end INTEGER, PRIMARY KEY(start,end)) WITHOUT ROWID")
        dst.execute("INSERT OR IGNORE INTO keep_bgp SELECT start,end FROM bgp_v4 ORDER BY RANDOM() LIMIT 250000")
        dst.execute("DELETE FROM bgp_v4 WHERE NOT EXISTS (SELECT 1 FROM keep_bgp k WHERE k.start=bgp_v4.start AND k.end=bgp_v4.end)")
        dst.commit()
    dst.execute("UPDATE whois_v4 SET raw=substr(raw,1,240)")
    dst.execute("UPDATE whois_v6 SET raw=substr(raw,1,240)")
    dst.commit()
    dst.execute("VACUUM")
    dst.close(); src.close()
    # gzip
    gz_path = dst_path.with_suffix(dst_path.suffix + ".gz")
    with open(dst_path, "rb") as fi, gzip.open(gz_path, "wb", compresslevel=9) as fo:
        shutil.copyfileobj(fi, fo)
    log(f"sample db: {dst_path.stat().st_size/1e6:.1f} MB, gz {gz_path.stat().st_size/1e6:.1f} MB")
    return gz_path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=None)
    ap.add_argument("--sample-db", default="")
    ap.add_argument("--rdns-shards", nargs="*", default=[])
    ap.add_argument("--skip-enrich", action="store_true")
    args = ap.parse_args()
    con = db_connect(args.db)
    if not args.skip_enrich:
        enrich_whois(con)
    if args.rdns_shards:
        export_rdns_sample(con, args.rdns_shards)
    export_stats(con)
    export_hosting_providers(con)
    export_vpn_nodes(con)
    if args.sample_db:
        make_sample_db(Path(args.db) if args.db else DATA / "ipdb.sqlite", Path(args.sample_db))
    con.close()


if __name__ == "__main__":
    main()
