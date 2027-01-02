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


def import_external_hosting(con):
    """Import hosting ranges discovered by the hosting-detection algorithm and
    the rDNS pipeline (committed under data/out/) so full-DB rebuilds keep them."""
    added = 0
    p = OUT / "classifiedHostingProviders.tsv"
    if p.exists():
        for line in p.read_text().splitlines():
            parts = line.split("\t")
            if len(parts) < 6:
                continue
            try:
                start, end = int(parts[0]), int(parts[1])
            except ValueError:
                continue
            provider = parts[3]
            domain = parts[4]
            insert_hosting_range(con, start, end, provider, domain, "hosting-detect", 0.9)
            added += 1
    p = OUT / "rdns_hosting_ranges.tsv"
    if p.exists():
        for line in p.read_text().splitlines()[1:]:
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            try:
                start, end = int(parts[0]), int(parts[1])
            except ValueError:
                continue
            insert_hosting_range(con, start, end, parts[2] or "rDNS detected hosting", "", "rdns", 0.7)
            added += 1
    # rDNS geolocation verdicts (data/out/rdns_geo_networks.csv)
    gp = OUT / "rdns_geo_networks.csv"
    if gp.exists():
        import csv as _csv
        with open(gp, newline="") as fh:
            for r in _csv.DictReader(fh):
                try:
                    import ipaddress as _ip
                    net = _ip.ip_network(r["network"], strict=False)
                    start, end = int(net.network_address), int(net.broadcast_address)
                    lat = float(r["latitude"]) if r.get("latitude") else None
                    lon = float(r["longitude"]) if r.get("longitude") else None
                    weight = float(r.get("weight") or 0.4)
                    ipc = int(r.get("ip_count") or 0)
                except Exception:  # noqa: BLE001
                    continue
                con.execute(
                    """INSERT INTO geo_networks(start,end,country_code,region,city,lat,lon,granularity,tier,weight,ip_count,rule,accuracy)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(start,end,rule) DO UPDATE SET ip_count=excluded.ip_count, weight=excluded.weight""",
                    (start, end, r.get("country", ""), r.get("region", ""), r.get("city", ""), lat, lon,
                     r.get("granularity", ""), r.get("tier", ""), weight, ipc, r.get("rule", ""), "LOW"))
                added += 1
    # purity-learner rules and discovered anonymizer IPs
    pp = OUT / "rdns_purity.json"
    if pp.exists():
        try:
            d = json.loads(pp.read_text())
            now = int(time.time())
            for x in d.get("promoted", []):
                kind = "tor" if x["rule"] in ("quintex.com",) else "vpn"
                con.execute(
                    """INSERT OR REPLACE INTO rdnz_rules(rule,kind,suffix,target_country,target_region,target_city,lat,lon,
                       ip_count,purity,promoted,created) VALUES(?,?,?,?,?,?,?,?,?,?,1,?)""",
                    (x["rule"], f"anonymizer_{kind}", x["rule"], "", "", "", None, None, x.get("total", 0),
                     x.get("purity", 0), now))
        except Exception:  # noqa: BLE001
            pass
    ap = OUT / "rdns_anonymizer_ips.json"
    if ap.exists():
        try:
            for x in json.loads(ap.read_text()):
                con.execute("INSERT OR REPLACE INTO rdns_anonymizer_ips(ip,rule,kind,ts) VALUES(?,?,?,?)",
                            (x["ip"], x.get("rule", ""), x.get("kind", ""), x.get("ts", 0)))
        except Exception:  # noqa: BLE001
            pass
    con.commit()
    log(f"external hosting/rdns artifacts imported: {added}")
    return added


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

    # ASNs (fall back to the organisation's domain from WHOIS when the ASN
    # record itself has no email/domain)
    org_domains = {}
    for nm, dom in con.execute("SELECT name, domain FROM whois_v4 WHERE domain!='' AND name!=''"):
        org_domains.setdefault(norm_name(nm), dom)
    asn_rows = con.execute("SELECT asn,org,descr,abuse,domain FROM asn").fetchall()
    upd = []
    for asn, org, descr, abuse, domain in asn_rows:
        text = org or descr or ""
        typ, _ = classify_org_type(text, domain or "", descr or "")
        dom = domain or pick_org_domain({"abuse_email": abuse or "", "raw": descr or ""})
        if not dom and org:
            dom = org_domains.get(norm_name(org), "")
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


def export_rdns_sample(con, rdns_paths: list[str], max_rows: int = 200000):
    """Load a sample of crawled PTR records into the rdns table for the API."""
    import rdnsz
    con.execute("DELETE FROM rdns")
    batch = []
    n = 0
    expanded = []
    for p in rdns_paths:
        pp = Path(p)
        if pp.is_dir():
            expanded.extend(sorted(str(x) for x in pp.glob("*.rdnsz")))
        else:
            expanded.append(p)
    for p in expanded:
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
    """Create a compact committable copy of the database.

    Built by ATTACHing the source and INSERT ... SELECTing only the rows that
    belong in the sample. The sample is always built in a temporary file and
    only then moved/gzipped into place, so src and dst may even be the same
    path (e.g. --db data/ipdb.sqlite --sample-db data/ipdb.sqlite).
    """
    src_path = Path(src_path)
    dst_path = Path(dst_path)
    gz_target = None
    if str(dst_path).endswith(".gz"):
        gz_target = dst_path
        tmp_db = dst_path.with_name(dst_path.name[:-3] + ".sample.tmp")
    else:
        tmp_db = dst_path.with_name(dst_path.name + ".sample.tmp")
    if tmp_db.exists():
        tmp_db.unlink()
    # migrate older source databases that lack the city column
    try:
        _src = sqlite3.connect(str(src_path))
        for _t in ("whois_v4", "whois_v6"):
            _cols = {r[1] for r in _src.execute(f"PRAGMA table_info({_t})")}
            if _cols and "city" not in _cols:
                _src.execute(f"ALTER TABLE {_t} ADD COLUMN city TEXT")
        _src.commit()
        _src.close()
    except Exception:  # noqa: BLE001
        pass
    dst = sqlite3.connect(str(tmp_db))
    dst.execute("PRAGMA journal_mode=OFF")
    dst.execute("PRAGMA synchronous=OFF")
    dst.executescript("""
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE whois_v4(start INTEGER, end INTEGER, rir TEXT, netname TEXT, name TEXT, domain TEXT, country TEXT, city TEXT,
  org_handle TEXT, abuse_email TEXT, abuse_name TEXT, abuse_address TEXT, abuse_phone TEXT, created TEXT,
  updated TEXT, raw TEXT, source TEXT, fetched_at INTEGER, type TEXT, abuser_score REAL, abuser_label TEXT,
  PRIMARY KEY(start, end, rir)) WITHOUT ROWID;
CREATE INDEX idx_whois_v4_start ON whois_v4(start);
CREATE TABLE whois_country(start INTEGER, end INTEGER, country TEXT, PRIMARY KEY(start, end)) WITHOUT ROWID;
CREATE INDEX idx_whois_country_start ON whois_country(start);
CREATE TABLE whois_v6(start TEXT, end TEXT, rir TEXT, netname TEXT, name TEXT, domain TEXT, country TEXT, city TEXT,
  org_handle TEXT, abuse_email TEXT, abuse_name TEXT, abuse_address TEXT, abuse_phone TEXT, created TEXT,
  updated TEXT, raw TEXT, source TEXT, fetched_at INTEGER, type TEXT, abuser_score REAL, abuser_label TEXT,
  PRIMARY KEY(start, end, rir)) WITHOUT ROWID;
CREATE TABLE asn(asn INTEGER PRIMARY KEY, org TEXT, descr TEXT, country TEXT, rir TEXT, abuse TEXT, domain TEXT,
  type TEXT, created TEXT, updated TEXT, active INTEGER DEFAULT 0, abuser_score REAL, abuser_label TEXT);
CREATE TABLE bgp_v4(start INTEGER, end INTEGER, prefix TEXT, asn INTEGER, PRIMARY KEY(start, end)) WITHOUT ROWID;
CREATE INDEX idx_bgp_v4_start ON bgp_v4(start);
CREATE TABLE bgp_v6(start TEXT, end TEXT, prefix TEXT, asn INTEGER, PRIMARY KEY(start, end)) WITHOUT ROWID;
CREATE TABLE cloud_ranges(start INTEGER, end INTEGER, provider TEXT, domain TEXT, region TEXT, service TEXT,
  extra TEXT, source TEXT, PRIMARY KEY(start, end, provider)) WITHOUT ROWID;
CREATE INDEX idx_cloud_start ON cloud_ranges(start);
CREATE TABLE cloud_ranges_v6(start TEXT, end TEXT, provider TEXT, domain TEXT, region TEXT, service TEXT, extra TEXT, source TEXT);
CREATE TABLE hosting_ranges(start INTEGER, end INTEGER, provider TEXT, domain TEXT, source TEXT, confidence REAL,
  PRIMARY KEY(start, end, provider)) WITHOUT ROWID;
CREATE INDEX idx_hosting_start ON hosting_ranges(start);
CREATE TABLE abuse_intervals(start INTEGER PRIMARY KEY, end INTEGER, sources INTEGER, feeds TEXT) WITHOUT ROWID;
CREATE TABLE tor_exits(ip INTEGER PRIMARY KEY, last_seen INTEGER, nickname TEXT, country TEXT, as_name TEXT, is_exit INTEGER DEFAULT 0);
CREATE TABLE vpn_exits(start INTEGER, end INTEGER, service TEXT, url TEXT, type TEXT, last_seen INTEGER, region TEXT,
  country_code TEXT, city TEXT, lat REAL, lon REAL, hostname TEXT, PRIMARY KEY(start, end, service)) WITHOUT ROWID;
CREATE TABLE geo_networks(start INTEGER, end INTEGER, country_code TEXT, region TEXT, city TEXT, lat REAL, lon REAL,
  granularity TEXT, tier TEXT, weight REAL, ip_count INTEGER, rule TEXT, accuracy TEXT,
  PRIMARY KEY(start, end, rule)) WITHOUT ROWID;
CREATE TABLE crawlers(start INTEGER, end INTEGER, name TEXT, source TEXT, PRIMARY KEY(start, end, name)) WITHOUT ROWID;
CREATE TABLE rdns(ip INTEGER PRIMARY KEY, status TEXT, hostname TEXT, fcrdns INTEGER, first_seen INTEGER, last_seen INTEGER);
CREATE TABLE rdnz_rules(rule TEXT PRIMARY KEY, kind TEXT, suffix TEXT, target_country TEXT, target_region TEXT,
  target_city TEXT, lat REAL, lon REAL, ip_count INTEGER, purity REAL, promoted INTEGER, created INTEGER);
CREATE TABLE org_types(name_norm TEXT PRIMARY KEY, type TEXT, domain TEXT, source TEXT, score REAL);
CREATE TABLE rdns_anonymizer_ips(ip INTEGER PRIMARY KEY, rule TEXT, kind TEXT, ts INTEGER);
CREATE TABLE proxy_ranges(start INTEGER, end INTEGER, feed TEXT, PRIMARY KEY(start, end, feed)) WITHOUT ROWID;
CREATE TABLE abuse_feeds(feed TEXT PRIMARY KEY, lines INTEGER, ts INTEGER);
CREATE TABLE geofeeds(url TEXT, start INTEGER, end INTEGER, rir TEXT, PRIMARY KEY(url, start, end)) WITHOUT ROWID;
""")
    dst.execute("ATTACH DATABASE ? AS src", (str(src_path),))
    def table_exists(name):
        return dst.execute("SELECT 1 FROM src.sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None
    if table_exists("meta"):
        dst.execute("INSERT INTO meta SELECT * FROM src.meta")
    src_whois_n = dst.execute("SELECT COUNT(*) FROM src.whois_v4").fetchone()[0] if table_exists("whois_v4") else 0
    if src_whois_n <= 200000:
        # source is already a compact sample: keep all of its WHOIS rows
        dst.execute("""INSERT INTO whois_v4 SELECT start,end,rir,netname,name,domain,country,COALESCE(city,''),org_handle,abuse_email,
            abuse_name,abuse_address,abuse_phone,created,updated,substr(raw,1,240),source,fetched_at,type,abuser_score,abuser_label
            FROM src.whois_v4""")
    else:
        dst.execute("""INSERT INTO whois_v4 SELECT start,end,rir,netname,name,domain,country,COALESCE(city,''),org_handle,abuse_email,
            abuse_name,abuse_address,abuse_phone,created,updated,substr(raw,1,240),source,fetched_at,type,abuser_score,abuser_label
            FROM src.whois_v4 WHERE (rir IN ('AFRINIC','LACNIC') AND name!='' AND abs(random()) % 5 = 0) OR (abs(random()) % 100 = 0)""")
    if dst.execute("SELECT COUNT(*) FROM whois_v4").fetchone()[0] < 100:
        dst.execute("""INSERT OR IGNORE INTO whois_v4 SELECT start,end,rir,netname,name,domain,country,org_handle,abuse_email,
            abuse_name,abuse_address,abuse_phone,created,updated,substr(raw,1,240),source,fetched_at,type,abuser_score,abuser_label
            FROM src.whois_v4 LIMIT 5000""")
    if table_exists("whois_v6"):
        src_v6_n = dst.execute("SELECT COUNT(*) FROM src.whois_v6").fetchone()[0]
        where_v6 = "" if src_v6_n <= 100000 else " WHERE abs(random()) % 50 = 0"
        dst.execute("""INSERT INTO whois_v6 SELECT start,end,rir,netname,name,domain,country,COALESCE(city,''),org_handle,abuse_email,
            abuse_name,abuse_address,abuse_phone,created,updated,substr(raw,1,240),source,fetched_at,type,abuser_score,abuser_label
            FROM src.whois_v6""" + where_v6)
    if table_exists("asn"):
        dst.execute("INSERT INTO asn SELECT * FROM src.asn")
    if table_exists("bgp_v4"):
        n = dst.execute("SELECT COUNT(*) FROM src.bgp_v4").fetchone()[0]
        if n <= 200000:
            dst.execute("INSERT INTO bgp_v4 SELECT * FROM src.bgp_v4")
        else:
            dst.execute("INSERT INTO bgp_v4 SELECT * FROM src.bgp_v4 WHERE abs(random()) % 10 = 0")
    if table_exists("bgp_v6"):
        dst.execute("INSERT INTO bgp_v6 SELECT * FROM src.bgp_v6 WHERE abs(random()) % 20 = 0")
    for t in ("cloud_ranges", "cloud_ranges_v6", "abuse_intervals", "tor_exits", "vpn_exits",
              "geo_networks", "crawlers", "rdns", "rdnz_rules", "org_types", "rdns_anonymizer_ips", "abuse_feeds",
              "geofeeds"):
        if table_exists(t):
            dst.execute(f"INSERT INTO {t} SELECT * FROM src.{t}")
    if table_exists("hosting_ranges"):
        dst.execute("INSERT INTO hosting_ranges SELECT * FROM src.hosting_ranges")
    if table_exists("whois_country") and dst.execute("SELECT COUNT(*) FROM src.whois_country").fetchone()[0] > 100000:
        # already merged country coverage from a previous build: keep it
        dst.execute("INSERT INTO whois_country SELECT * FROM src.whois_country")
        src_has_country = True
    else:
        src_has_country = False
    if table_exists("whois_v4") and not src_has_country:
        # compact country coverage for every network (used by rDNS geo mining),
        # merged into contiguous same-country intervals to keep the file small
        dst.execute("""INSERT OR IGNORE INTO whois_country SELECT start,end,upper(country) FROM src.whois_v4
            WHERE country!='' AND length(country)=2 ORDER BY (end-start) DESC""")
        dst.execute("""CREATE TABLE IF NOT EXISTS whois_country_merged(start INTEGER, end INTEGER, country TEXT, PRIMARY KEY(start,end)) WITHOUT ROWID""")
        dst.execute("""INSERT INTO whois_country_merged
            SELECT MIN(start), MAX(end), country FROM (
              SELECT start,end,country,
                     SUM(newgrp) OVER (ORDER BY start) AS grp
              FROM (
                SELECT start,end,country,
                       CASE WHEN LAG(end) OVER (ORDER BY start) < start-1
                                 OR COALESCE(LAG(country) OVER (ORDER BY start),'') != country
                            THEN 1 ELSE 0 END AS newgrp
                FROM (SELECT start,end,country FROM whois_country ORDER BY start)
              )
            ) GROUP BY grp, country""")
        dst.execute("DROP TABLE whois_country")
        dst.execute("ALTER TABLE whois_country_merged RENAME TO whois_country")
        dst.execute("CREATE INDEX idx_whois_country_start ON whois_country(start)")
    elif src_has_country:
        dst.execute("CREATE INDEX IF NOT EXISTS idx_whois_country_start ON whois_country(start)")
    if table_exists("proxy_ranges"):
        dst.execute("INSERT INTO proxy_ranges SELECT * FROM src.proxy_ranges WHERE abs(random()) % 200 = 0")
    dst.commit()
    try:
        dst.execute("DETACH DATABASE src")
    except Exception:  # noqa: BLE001
        pass
    dst.execute("PRAGMA journal_mode=DELETE")
    dst.execute("VACUUM")
    dst.close()
    if gz_target is not None:
        with open(tmp_db, "rb") as fi, gzip.open(gz_target, "wb", compresslevel=9) as fo:
            shutil.copyfileobj(fi, fo)
        tmp_db.unlink()
        log(f"sample db: gz {gz_target.stat().st_size/1e6:.1f} MB -> {gz_target}")
    else:
        tmp_db.replace(dst_path)
        log(f"sample db: {dst_path.stat().st_size/1e6:.1f} MB -> {dst_path}")
    return gz_target or dst_path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=None)
    ap.add_argument("--sample-db", default="")
    ap.add_argument("--rdns-shards", nargs="*", default=[])
    ap.add_argument("--skip-enrich", action="store_true")
    ap.add_argument("--only-sample-db", action="store_true")
    ap.add_argument("--skip-exports", action="store_true", help="load rdns sample + build sample DB without overwriting full-DB exports")
    args = ap.parse_args()
    if args.only_sample_db:
        make_sample_db(Path(args.db) if args.db else DATA / "ipdb.sqlite", Path(args.sample_db))
        return
    con = db_connect(args.db)
    if not args.skip_enrich:
        enrich_whois(con)
        import_external_hosting(con)
    if args.rdns_shards:
        export_rdns_sample(con, args.rdns_shards)
    if not args.skip_exports:
        export_stats(con)
        export_hosting_providers(con)
        export_vpn_nodes(con)
    con.close()
    if args.sample_db:
        make_sample_db(Path(args.db) if args.db else DATA / "ipdb.sqlite", Path(args.sample_db))


if __name__ == "__main__":
    main()
