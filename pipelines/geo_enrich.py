#!/usr/bin/env python3
"""Geolocation enrichment from RFC 8805 geofeeds and WHOIS postal addresses.

  * Geofeeds: operators publish exact prefix -> country/region/city/lat/lon
    mappings in RFC 8805 geofeed files; the URLs are discovered in WHOIS
    remarks (RIPE/APNIC/AFRINIC/LACNIC/ARIN RDAP) and stored in `geofeeds`.
    Rows enter geo_networks with weight 1.0 and accuracy VERY_HIGH - the same
    highest-confidence source ipapi.is describes ("VERY_HIGH usually means the
    network operator published the location in an RFC 8805 geofeed").
  * WHOIS city: LACNIC carries a `city` field on every inetnum; RIPE/ARIN/
    APNIC addresses contain the city in the organisation address. City names
    are matched against the OurAirports municipality/capital dictionary and
    must agree with the WHOIS country. Weight 0.70, accuracy MEDIUM.

Reverse-DNS hints (weight 0.25-0.60) and country-level fallbacks remain
below these, preserving the corroborate-never-override ordering.
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DATA, UA, db_connect, log, meta_set  # noqa: E402
from geo_mine import GeoData  # noqa: E402

OUT = DATA / "out"


def fetch_geofeed(url: str, timeout: int = 15):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = r.read(4_000_000)
        return url, data.decode("utf-8", "replace")
    except Exception as exc:  # noqa: BLE001
        return url, f"__ERROR__{type(exc).__name__}"


def parse_geofeed(text: str):
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        p = [x.strip() for x in line.split(",")]
        if len(p) < 5:
            continue
        prefix = p[0]
        if "/" not in prefix:
            continue
        try:
            import ipaddress
            net = ipaddress.ip_network(prefix, strict=False)
            if net.version != 4:
                continue
            start, end = int(net.network_address), int(net.broadcast_address)
        except Exception:  # noqa: BLE001
            continue
        cc = p[1].upper()[:2] if len(p) > 1 else ""
        region = p[2] if len(p) > 2 else ""
        city = p[3] if len(p) > 3 else ""
        # RFC 8805: prefix,country,region,city,postal,lat,lon ; some feeds omit postal
        lat = lon = None
        if len(p) >= 7:
            try:
                lat, lon = float(p[5]), float(p[6])
            except ValueError:
                lat = lon = None
        elif len(p) == 6:
            try:
                lat, lon = float(p[4]), float(p[5])
            except ValueError:
                lat = lon = None
        if lat is not None and not (-90 <= lat <= 90 and -180 <= lon <= 180):
            lat = lon = None
        yield {"start": start, "end": end, "cc": cc, "region": region, "city": city, "lat": lat, "lon": lon}


def enrich_geofeeds(con, geo: GeoData, workers: int = 16):
    rows = con.execute("SELECT DISTINCT url FROM geofeeds").fetchall()
    urls = [r[0] for r in rows if r[0]]
    log(f"geofeeds: {len(urls)} distinct URLs discovered in WHOIS")
    ok_urls = 0
    entries = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for url, text in pool.map(fetch_geofeed, urls):
            if text.startswith("__ERROR__"):
                continue
            parsed = list(parse_geofeed(text))
            if not parsed:
                continue
            ok_urls += 1
            for e in parsed:
                # fill coordinates from the city dictionary when missing
                if e["lat"] is None and e["city"]:
                    key = re.sub(r"[^a-z]", "", e["city"].lower())
                    for city, cc, lat, lon in geo.cities_by_name.get(key, []):
                        if not e["cc"] or cc == e["cc"]:
                            e["lat"], e["lon"] = lat, lon
                            break
                entries.append(e)
    n = 0
    for e in entries:
        gran = "city" if e["city"] else ("region" if e["region"] else "country")
        con.execute(
            """INSERT INTO geo_networks(start,end,country_code,region,city,lat,lon,granularity,tier,weight,ip_count,rule,accuracy)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(start,end,rule) DO UPDATE SET
                 country_code=excluded.country_code, region=excluded.region, city=excluded.city,
                 lat=excluded.lat, lon=excluded.lon, granularity=excluded.granularity,
                 weight=excluded.weight, accuracy=excluded.accuracy""",
            (e["start"], e["end"], e["cc"], e["region"], e["city"], e["lat"], e["lon"], gran,
             "geofeed", 1.0, e["end"] - e["start"] + 1, "geofeed", "VERY_HIGH"))
        n += 1
    con.commit()
    log(f"geofeeds: {ok_urls} reachable feeds, {n} prefix rows loaded")
    return {"urls": len(urls), "reachable": ok_urls, "rows": n}


def enrich_whois_cities(con, geo: GeoData):
    """Match WHOIS city / postal-address text against the city dictionary."""
    t0 = time.time()
    n = 0
    matched = 0
    skipped = 0
    cur_start = -1
    batch = []
    while True:
        chunk = con.execute(
            "SELECT start,end,country,city,abuse_address FROM whois_v4 WHERE start>? ORDER BY start LIMIT 50000",
            (cur_start,)).fetchall()
        if not chunk:
            break
        cur_start = chunk[-1][0]
        for start, end, country, city, addr in chunk:
            n += 1
            cc = (country or "").upper()
            if len(cc) != 2:
                skipped += 1
                continue
            cands = []
            texts = []
            if city:
                texts.append(city)
            if addr:
                texts.append(addr)
            found = None
            for text in texts:
                # split address into segments and also try individual words
                segs = re.split(r"[,;/\n|]+", text)
                toks = []
                for seg in segs:
                    seg = seg.strip()
                    if not seg:
                        continue
                    key = re.sub(r"[^a-z]", "", seg.lower())
                    if len(key) >= 4 and key in geo.cities_by_name:
                        toks.append(key)
                    for w in seg.split():
                        k2 = re.sub(r"[^a-z]", "", w.lower())
                        if len(k2) >= 4 and k2 in geo.cities_by_name:
                            toks.append(k2)
                for key in toks:
                    in_cc = [c for c in geo.cities_by_name.get(key, []) if c[1] == cc]
                    if len(in_cc) == 1:
                        found = in_cc[0]
                        break
                    if len(in_cc) > 1:
                        # several cities share the name in this country: pick
                        # the most populous-looking (first from airports order)
                        found = in_cc[0]
                        break
                if found:
                    break
            if not found:
                skipped += 1
                continue
            city_name, _, lat, lon = found
            batch.append((start, end, cc, "", city_name, lat, lon, "city", "whois_city", 0.70,
                          end - start + 1, "whois-city", "MEDIUM"))
            matched += 1
        if batch:
            con.executemany(
                """INSERT INTO geo_networks(start,end,country_code,region,city,lat,lon,granularity,tier,weight,ip_count,rule,accuracy)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(start,end,rule) DO UPDATE SET city=excluded.city, lat=excluded.lat,
                     lon=excluded.lon, country_code=excluded.country_code, accuracy=excluded.accuracy""", batch)
            con.commit()
            batch = []
        if len(chunk) < 50000:
            break
    log(f"whois city: {matched}/{n} networks matched ({skipped} skipped) in {time.time()-t0:.1f}s")
    return {"rows": n, "matched": matched, "skipped": skipped}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=None)
    ap.add_argument("--skip-geofeeds", action="store_true")
    ap.add_argument("--skip-cities", action="store_true")
    args = ap.parse_args()
    con = db_connect(args.db)
    geo = GeoData()
    stats = {}
    if not args.skip_geofeeds:
        stats["geofeeds"] = enrich_geofeeds(con, geo)
    if not args.skip_cities:
        stats["whois_cities"] = enrich_whois_cities(con, geo)
    stats["geo_networks_total"] = con.execute("SELECT COUNT(*) FROM geo_networks").fetchone()[0]
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "geo_enrich.json").write_text(json.dumps(stats, indent=2))
    meta_set(con, "geo_enrich_stats", stats)
    log("geo enrich done:", stats)
    con.close()


if __name__ == "__main__":
    main()
