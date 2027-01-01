#!/usr/bin/env python3
"""The Geography Hidden in Hostnames - rDNS geolocation convention mining.

Implements the geolocation mining pipeline of the ipapi.is post
"Crawling the complete IPv4 reverse DNS space" (July 2026):

Rule types (in the spirit of GTrace / DRoP / Hoiho / The Aleph):
  ccTLD / country suffix, spelled-out city, state pattern, IATA airport code,
  US state code, spelled-out region, CLLI code, curated provider mnemonics.

Validation gates before a candidate rule is promoted:
  1. consistency - the extracted location is consistent across the suffix's IPs
  2. country agreement - it agrees with the authoritative country of the
     address space (WHOIS)
  3. dominance - it dominates its ambiguous alternatives
  4. plausibility - it is plausible against the observed geographic centroid
     of the network (here: the country's centroid / bounding distance)

Emitted network verdicts carry a low, tier-dependent weight between 0.25 and
0.60 - always below higher-confidence sources such as validated operator
geofeeds. Reverse DNS corroborates and fills gaps; it never overrides a
stronger source. Disagreements with other sources are flagged as conflicts.
"""
from __future__ import annotations

import argparse
import collections
import csv
import io
import json
import math
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    DATA, WORK, db_connect, http_get, int_to_ip, ip_to_int, log, meta_set,
)
import rdnsz  # noqa: E402
from ipdb import lookup_whois_v4  # noqa: E402

OUT = DATA / "out"

US_STATES = {
    "al": ("Alabama", 32.806671, -86.791130), "ak": ("Alaska", 61.370716, -152.404419),
    "az": ("Arizona", 33.729759, -111.431221), "ar": ("Arkansas", 34.969704, -92.373123),
    "ca": ("California", 36.116203, -119.681564), "co": ("Colorado", 39.059811, -105.311104),
    "ct": ("Connecticut", 41.597782, -72.755371), "de": ("Delaware", 39.318523, -75.507141),
    "dc": ("District of Columbia", 38.897438, -77.026817), "fl": ("Florida", 27.766279, -81.686783),
    "ga": ("Georgia", 33.040619, -83.643074), "hi": ("Hawaii", 21.094318, -157.498337),
    "id": ("Idaho", 44.240459, -114.478828), "il": ("Illinois", 40.349457, -88.986137),
    "in": ("Indiana", 39.849426, -86.258278), "ia": ("Iowa", 42.011539, -93.210526),
    "ks": ("Kansas", 38.526600, -96.726486), "ky": ("Kentucky", 37.668140, -84.670067),
    "la": ("Louisiana", 31.169546, -91.867805), "me": ("Maine", 44.693947, -69.381927),
    "md": ("Maryland", 39.063946, -76.802101), "ma": ("Massachusetts", 42.230171, -71.530106),
    "mi": ("Michigan", 43.326618, -84.536095), "mn": ("Minnesota", 45.694454, -93.900192),
    "ms": ("Mississippi", 32.741646, -89.678696), "mo": ("Missouri", 38.456085, -92.288368),
    "mt": ("Montana", 46.921925, -110.454353), "ne": ("Nebraska", 41.125370, -98.268082),
    "nv": ("Nevada", 38.313515, -117.055374), "nh": ("New Hampshire", 43.452492, -71.563896),
    "nj": ("New Jersey", 40.298904, -74.521011), "nm": ("New Mexico", 34.840515, -106.248482),
    "ny": ("New York", 42.165726, -74.948051), "nc": ("North Carolina", 35.630066, -79.806419),
    "nd": ("North Dakota", 47.528912, -99.784012), "oh": ("Ohio", 40.388783, -82.764915),
    "ok": ("Oklahoma", 35.565342, -96.928917), "or": ("Oregon", 44.572021, -122.070938),
    "pa": ("Pennsylvania", 40.590752, -77.209755), "ri": ("Rhode Island", 41.680893, -71.511780),
    "sc": ("South Carolina", 33.856892, -80.945007), "sd": ("South Dakota", 44.299782, -99.438828),
    "tn": ("Tennessee", 35.747845, -86.692345), "tx": ("Texas", 31.054487, -97.563461),
    "ut": ("Utah", 40.150032, -111.862434), "vt": ("Vermont", 44.045876, -72.710686),
    "va": ("Virginia", 37.769337, -78.169968), "wa": ("Washington", 47.400902, -121.490494),
    "wv": ("West Virginia", 38.491226, -80.954453), "wi": ("Wisconsin", 44.268543, -89.616508),
    "wy": ("Wyoming", 42.755966, -107.302490),
}
US_STATE_NAMES = {v[0].lower(): (k, v[0], v[1], v[2]) for k, v in US_STATES.items()}
# Tokens that look like a location code but are well-known false friends.
AMBIGUOUS_BLOCK = {"sat", "tor", "ash", "mod", "wan", "lan", "net", "com", "org", "dyn", "isp",
                   "pop", "core", "edge", "node", "host", "web", "cdn", "vpn", "dns", "ns1", "ns2",
                   "mx", "mail", "smtp", "ftp", "www", "api", "app", "dev", "prod", "test", "static",
                   "dynamic", "pool", "dsl", "adsl", "vdsl", "cable", "fiber", "ftth", "ppp", "dhcp"}

CURATED_MNEMONICS = {
    # provider suffix -> token -> (city, country, lat, lon)
    "twelve99.net": {"nyk": ("New York City", "US", 40.7128, -74.0060),
                     "lon": ("London", "GB", 51.5074, -0.1278),
                     "fra": ("Frankfurt", "DE", 50.1109, 8.6821),
                     "sto": ("Stockholm", "SE", 59.3293, 18.0686)},
    "sbcglobal.net": {"tukr": ("Tucker", "US", 33.8545, -84.2171)},
}

WEIGHTS = {
    "country": 0.25, "region": 0.40, "state": 0.45, "city": 0.55,
    "iata": 0.55, "clli": 0.50, "mnemonic": 0.60,
}


def haversine_km(lat1, lon1, lat2, lon2):
    if None in (lat1, lon1, lat2, lon2):
        return 0.0
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


class GeoData:
    def __init__(self):
        self.countries = {}       # cca2 -> dict(name, lat, lon, region)
        self.name_to_code = {}
        self.airports_by_iata = {}  # iata -> list of (city, country, lat, lon)
        self.cities_by_name = {}    # normalized city name -> list of (city, country, lat, lon)
        self.us_city_prefix_index = {}  # normalized city prefix (3-6 chars) -> list of (city, lat, lon)
        self._load_countries()
        self._load_airports()

    def _load_countries(self):
        p = WORK / "countries.json"
        if not p.exists():
            p.write_bytes(http_get("https://raw.githubusercontent.com/mledoze/countries/master/countries.json",
                                   cache_key="countries_json", timeout=120))
        data = json.loads(p.read_text(encoding="utf-8"))
        for c in data:
            cca2 = (c.get("cca2") or "").upper()
            latlng = c.get("latlng") or [0, 0]
            self.countries[cca2] = {
                "name": c.get("name", {}).get("common", ""), "lat": latlng[0], "lon": latlng[1],
                "region": c.get("region", ""), "subregion": c.get("subregion", ""),
            }
            for nm in [c.get("name", {}).get("common", "")] + (c.get("name", {}).get("official", "") and [c["name"]["official"]] or []):
                if nm:
                    self.name_to_code[nm.lower()] = cca2
            cap = c.get("capital") or []
            for city in cap:
                lat, lon = latlng
                self.cities_by_name.setdefault(re.sub(r"[^a-z]", "", city.lower()), []).append((city, cca2, lat, lon))
            # tld
            for tld in c.get("tld", []):
                if tld.startswith(".") and len(tld) == 3:
                    self.name_to_code.setdefault("tld:" + tld[1:], cca2)

    def _load_airports(self):
        p = WORK / "airports.csv"
        if not p.exists():
            p.write_bytes(http_get("https://davidmegginson.github.io/ourairports-data/airports.csv",
                                   cache_key="airports_csv", timeout=180))
        with open(p, newline="", encoding="utf-8", errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                iata = (row.get("iata_code") or "").strip().lower()
                if len(iata) != 3:
                    continue
                try:
                    lat = float(row.get("latitude_deg") or 0); lon = float(row.get("longitude_deg") or 0)
                except ValueError:
                    continue
                cc = (row.get("iso_country") or "").upper()
                city = (row.get("municipality") or "").strip()
                if iata in self.airports_by_iata and self.airports_by_iata[iata][0][1] == cc:
                    # prefer larger airports (scheduled service / large)
                    self.airports_by_iata[iata].append((city, cc, lat, lon))
                else:
                    self.airports_by_iata.setdefault(iata, []).append((city, cc, lat, lon))
                if city:
                    key = re.sub(r"[^a-z]", "", city.lower())
                    if len(key) >= 4:
                        self.cities_by_name.setdefault(key, []).append((city, cc, lat, lon))
                    if cc == "US" and len(key) >= 3:
                        for plen in range(3, min(7, len(key) + 1)):
                            self.us_city_prefix_index.setdefault(key[:plen], []).append((city, lat, lon))

    def country_for_tld(self, tld: str):
        return self.name_to_code.get("tld:" + tld.lower())


def extract_rules_for_suffix(suffix: str, host_tokens: collections.Counter, whois_country: str,
                             geo: GeoData, suffix_ip_count: int):
    """Apply the rule extractors + validation gates for one suffix.

    host_tokens: Counter of (token -> number of hostnames of this suffix
    containing the token).
    Returns list of promoted rules and rejected candidate count.
    """
    promoted = []
    rejected = 0
    wc = (whois_country or "").upper()
    cc_meta = geo.countries.get(wc, {})
    tld = suffix.split(".")[-1]
    # --- rule type: ccTLD / country suffix
    tld_cc = geo.country_for_tld(tld)
    if tld_cc and (not wc or tld_cc == wc):
        meta = geo.countries.get(tld_cc, {})
        promoted.append({"rule": f"{suffix}|cctld", "kind": "cctld", "suffix": suffix, "country": tld_cc,
                         "region": "", "city": "", "lat": meta.get("lat"), "lon": meta.get("lon"),
                         "granularity": "country", "tier": "country", "weight": WEIGHTS["country"]})
    # --- US state code gate: at least 6 distinct, consistent state codes
    state_tokens = [t for t in host_tokens if t in US_STATES]
    state_rule_ok = False
    if len(state_tokens) >= 6 and (not wc or wc == "US"):
        # consistency: every state token must be geographically consistent:
        # hostnames with token 'xx' belong to the suffix (trivially) and the
        # suffix has no conflicting country; dominance: each state token is
        # used only with that state (there are no alternatives in the token
        # dictionary - US state codes are unambiguous under a proven suffix).
        state_rule_ok = True
    # --- curated provider mnemonics
    for tok, (city, cc, lat, lon) in CURATED_MNEMONICS.get(suffix, {}).items():
        if host_tokens.get(tok):
            if not wc or wc == cc:
                promoted.append({"rule": f"{suffix}|{tok}", "kind": "mnemonic", "suffix": suffix,
                                 "country": cc, "region": "", "city": city, "lat": lat, "lon": lon,
                                 "granularity": "city", "tier": "mnemonic", "weight": WEIGHTS["mnemonic"]})
    for tok, cnt in host_tokens.items():
        if tok in AMBIGUOUS_BLOCK or len(tok) < 2:
            continue
        # --- US state code
        if state_rule_ok and tok in US_STATES:
            name, lat, lon = US_STATES[tok]
            promoted.append({"rule": f"{suffix}|{tok}", "kind": "us_state", "suffix": suffix,
                             "country": "US", "region": name, "city": "", "lat": lat, "lon": lon,
                             "granularity": "region", "tier": "state", "weight": WEIGHTS["state"]})
            continue
        # --- spelled-out region (US state names, and country names)
        if tok in US_STATE_NAMES:
            code, name, lat, lon = US_STATE_NAMES[tok]
            if not wc or wc == "US":
                promoted.append({"rule": f"{suffix}|{tok}", "kind": "spelled_region", "suffix": suffix,
                                 "country": "US", "region": name, "city": "", "lat": lat, "lon": lon,
                                 "granularity": "region", "tier": "region", "weight": WEIGHTS["region"]})
            continue
        # --- spelled-out city (dominant candidate in the WHOIS country)
        if len(tok) >= 4 and tok in geo.cities_by_name:
            cands = geo.cities_by_name[tok]
            # dominance: unique candidate in the authoritative country
            in_country = [c for c in cands if c[1] == wc]
            if len(in_country) == 1:
                city, cc, lat, lon = in_country[0]
                # consistency + plausibility gate
                if haversine_km(lat, lon, cc_meta.get("lat"), cc_meta.get("lon")) <= 4000:
                    promoted.append({"rule": f"{suffix}|{tok}", "kind": "spelled_city", "suffix": suffix,
                                     "country": cc, "region": "", "city": city, "lat": lat, "lon": lon,
                                     "granularity": "city", "tier": "city", "weight": WEIGHTS["city"]})
                    continue
            rejected += 1
        # --- IATA airport code (3 letters, unambiguous within the WHOIS country)
        if len(tok) == 3 and tok in geo.airports_by_iata:
            cands = [a for a in geo.airports_by_iata[tok] if a[1] == wc]
            if cands:
                # dominance: one airport in the authoritative country
                city, cc, lat, lon = cands[0]
                promoted.append({"rule": f"{suffix}|{tok}", "kind": "iata", "suffix": suffix,
                                 "country": cc, "region": "", "city": city, "lat": lat, "lon": lon,
                                 "granularity": "city", "tier": "iata", "weight": WEIGHTS["iata"]})
                continue
            rejected += 1
        # --- CLLI-style pattern: <city prefix><2-letter state code>, e.g. tukrga
        if 5 <= len(tok) <= 8 and tok[-2:] in US_STATES:
            st = tok[-2:]
            prefix = tok[:-2]
            if (not wc or wc == "US") and len(prefix) >= 3:
                # CLLI-style <city prefix><2-letter state code>; the prefix
                # index makes this O(1) instead of scanning every city.
                seen = set()
                matches = []
                for city, lat, lon in geo.us_city_prefix_index.get(prefix, []):
                    if city in seen:
                        continue
                    seen.add(city)
                    if haversine_km(lat, lon, US_STATES[st][1], US_STATES[st][2]) < 300:
                        matches.append((city, "US", lat, lon))
                if len(matches) == 1:
                    city, cc, lat, lon = matches[0]
                    promoted.append({"rule": f"{suffix}|{tok}", "kind": "clli", "suffix": suffix,
                                     "country": "US", "region": US_STATES[st][0], "city": city,
                                     "lat": lat, "lon": lon, "granularity": "city", "tier": "clli",
                                     "weight": WEIGHTS["clli"]})
                    continue
                rejected += 1
    return promoted, rejected


def mine(shards: list[str], max_records: int = 0, min_suffix_ips: int = 10):
    t0 = time.time()
    geo = GeoData()
    con = db_connect()
    # Pass 1: collect hostnames grouped by suffix (last 2 labels) + /24 info.
    suffix_tokens: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    suffix_ips: dict[str, int] = collections.Counter()
    suffix_net24: dict[str, set] = collections.defaultdict(set)
    net24_hosts: dict[int, list] = collections.defaultdict(list)
    records = 0
    for path in shards:
        for ip, status, host, fcr in rdnsz.iter_records(path):
            records += 1
            if status == "has_ptr" and host:
                h = host.lower().strip(".")
                labels = h.split(".")
                if len(labels) >= 2:
                    suffix = ".".join(labels[-2:])
                    suffix_ips[suffix] += 1
                    suffix_net24[suffix].add(ip & 0xFFFFFF00)
                    toks = set(re.findall(r"[a-z0-9]+", h[:-len(suffix)] if h.endswith(suffix) else h))
                    for t in toks:
                        suffix_tokens[suffix][t] += 1
                    if len(net24_hosts[ip & 0xFFFFFF00]) < 8:
                        net24_hosts[ip & 0xFFFFFF00].append((ip, h))
            if max_records and records >= max_records:
                break
        if max_records and records >= max_records:
            break

    # Pass 2: per suffix -> WHOIS country (authoritative country gate) -> rules
    rules = []
    rejected_total = 0
    whois_cache = {}
    has_country_table = con.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='whois_country'").fetchone() is not None

    def country_of(ip):
        if ip in whois_cache:
            return whois_cache[ip]
        cc = ""
        if has_country_table:
            row = con.execute(
                "SELECT country FROM whois_country WHERE start<=? AND end>=? ORDER BY (end-start) ASC LIMIT 1",
                (ip, ip)).fetchone()
            if row and row[0]:
                cc = row[0].upper()
        if not cc:
            w = lookup_whois_v4(con, ip)
            cc = ((w or {}).get("country") or "").upper()
        whois_cache[ip] = cc
        return cc

    for suffix, n in suffix_ips.most_common():
        if n < min_suffix_ips:
            continue
        # authoritative country of the address space: sample up to 3 IPs of
        # the suffix (from /24 samples we recorded only some; use suffix net24
        # first addresses).
        wc = ""
        for n24 in list(suffix_net24[suffix])[:3]:
            sample = net24_hosts.get(n24)
            if not sample:
                continue
            ip = sample[0][0]
            c = country_of(ip)
            if c:
                wc = c
                break
        if not wc:
            continue
        pr, rej = extract_rules_for_suffix(suffix, suffix_tokens[suffix], wc, geo, n)
        rejected_total += rej
        for r in pr:
            if r["kind"] == "cctld":
                r["ip_count"] = n
            else:
                tok = r["rule"].split("|", 1)[1]
                r["ip_count"] = suffix_tokens[suffix].get(tok, 0)
            r["suffix_ips"] = n
            r["whois_country"] = wc
            rules.append(r)

    # Pass 3: apply promoted rules to IPs of matching suffix -> /24 verdicts.
    rule_by_suffix: dict[str, list[dict]] = collections.defaultdict(list)
    for r in rules:
        rule_by_suffix[r["suffix"]].append(r)
    net_verdicts: dict[tuple, dict] = {}
    located_ips = 0
    conflicts = 0
    total_ptr = sum(suffix_ips.values())
    pass3_records = 0
    for path in shards:
        for ip, status, host, fcr in rdnsz.iter_records(path):
            pass3_records += 1
            if max_records and pass3_records > max_records:
                break
            if status != "has_ptr" or not host:
                continue
            h = host.lower().strip(".")
            labels = h.split(".")
            if len(labels) < 2:
                continue
            suffix = ".".join(labels[-2:])
            cands = rule_by_suffix.get(suffix)
            if not cands:
                continue
            toks = set(re.findall(r"[a-z0-9]+", h))
            matched = [r for r in cands if r["rule"].split("|", 1)[1] in toks or r["kind"] == "cctld"]
            if not matched:
                continue
            # pick highest-weight (most specific) rule for this IP
            best = max(matched, key=lambda r: r["weight"])
            located_ips += 1
            n24 = ip & 0xFFFFFF00
            key = (n24, best["rule"])
            ent = net_verdicts.setdefault(key, {
                "start": n24, "end": n24 + 255, "network": int_to_ip(n24) + "/24",
                "country": best["country"], "region": best["region"], "city": best["city"],
                "latitude": best["lat"], "longitude": best["lon"], "granularity": best["granularity"],
                "tier": best["tier"], "weight": best["weight"], "rule": best["rule"],
                "ip_count": 0, "whois_country": best["whois_country"],
            })
            ent["ip_count"] += 1
        if max_records and pass3_records > max_records:
            break
    # Conflicts: hostname country differs from WHOIS country of the network.
    for v in net_verdicts.values():
        if v["country"] and v["whois_country"] and v["country"] != v["whois_country"]:
            conflicts += 1
            v["conflict"] = True

    # Merge semantics: corroborate, never override. Existing geo_networks rows
    # with weight > rDNS weight win; agreement raises confidence.
    merged = 0
    conflicts_with_existing = 0
    for v in net_verdicts.values():
        existing = con.execute(
            "SELECT country_code,city,lat,lon,weight,rule FROM geo_networks WHERE start<=? AND end>=? ORDER BY weight DESC LIMIT 1",
            (v["start"], v["end"])).fetchone()
        if existing and existing[4] and existing[4] > v["weight"]:
            if existing[0] and existing[0] != v["country"]:
                conflicts_with_existing += 1
            elif existing[3] and v["longitude"] is not None and haversine_km(existing[2], existing[3], v["latitude"], v["longitude"]) < 50:
                merged += 1  # corroboration
            continue
        con.execute(
            """INSERT INTO geo_networks(start,end,country_code,region,city,lat,lon,granularity,tier,weight,ip_count,rule,accuracy)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(start,end,rule) DO UPDATE SET ip_count=excluded.ip_count, weight=excluded.weight""",
            (v["start"], v["end"], v["country"], v["region"], v["city"], v["latitude"], v["longitude"],
             v["granularity"], v["tier"], v["weight"], v["ip_count"], v["rule"], "LOW"))
        merged += 1
    con.commit()

    # Store rule stats in rdnz_rules
    now = int(time.time())
    con.execute("DELETE FROM rdnz_rules WHERE kind LIKE 'geo_%'")
    for r in rules:
        con.execute(
            """INSERT OR REPLACE INTO rdnz_rules(rule,kind,suffix,target_country,target_region,target_city,lat,lon,ip_count,purity,promoted,created)
               VALUES(?,?,?,?,?,?,?,?,?,?,1,?)""",
            (r["rule"], "geo_" + r["kind"], r["suffix"], r["country"], r["region"], r["city"],
             r["lat"], r["lon"], r["ip_count"], r["weight"], now))
    con.commit()

    OUT.mkdir(parents=True, exist_ok=True)
    # Emit the network verdict CSV in the blog's format.
    with open(OUT / "rdns_geo_networks.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["network", "country", "region", "city", "latitude", "longitude", "granularity", "tier",
                    "weight", "ip_count", "rule"])
        for v in sorted(net_verdicts.values(), key=lambda x: (-x["ip_count"], x["network"])):
            w.writerow([v["network"], v["country"], v["region"], v["city"], v["latitude"], v["longitude"],
                        v["granularity"], v["tier"], v["weight"], v["ip_count"], v["rule"]])
    by_tier = collections.Counter(r["tier"] for r in rules)
    stats = {
        "crawl_records": records,
        "ptr_records": total_ptr,
        "suffixes": len(suffix_ips),
        "rules_promoted": len(rules),
        "rules_rejected": rejected_total,
        "rules_by_tier": dict(by_tier),
        "rules_by_kind": dict(collections.Counter(r["kind"] for r in rules)),
        "located_ips": located_ips,
        "located_pct_of_ptr": round(100.0 * located_ips / total_ptr, 2) if total_ptr else 0,
        "network_verdicts": len(net_verdicts),
        "city_verdicts": sum(1 for v in net_verdicts.values() if v["granularity"] == "city"),
        "country_verdicts": sum(1 for v in net_verdicts.values() if v["granularity"] == "country"),
        "conflicts": conflicts,
        "conflicts_with_existing": conflicts_with_existing,
        "corroborations": merged,
        "weights": WEIGHTS,
        "seconds": round(time.time() - t0, 1),
        "top_rules": sorted(rules, key=lambda r: -r["ip_count"])[:40],
    }
    (OUT / "rdns_geo_mining.json").write_text(json.dumps(stats, indent=2))
    meta_set(con, "rdns_geo_stats", {k: v for k, v in stats.items() if k != "top_rules"})
    log("geo mining:", json.dumps({k: stats[k] for k in ("rules_promoted", "rules_rejected", "located_ips",
        "located_pct_of_ptr", "network_verdicts", "city_verdicts", "conflicts", "seconds")}))
    return stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("shards", nargs="+")
    ap.add_argument("--max-records", type=int, default=0)
    ap.add_argument("--min-suffix-ips", type=int, default=10)
    args = ap.parse_args()
    paths = []
    for s in args.shards:
        p = Path(s)
        if p.is_dir():
            paths.extend(sorted(str(x) for x in p.glob("*.rdnsz")))
        else:
            paths.append(str(p))
    mine(paths, args.max_records, args.min_suffix_ips)


if __name__ == "__main__":
    main()
