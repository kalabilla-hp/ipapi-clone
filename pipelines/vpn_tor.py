#!/usr/bin/env python3
"""VPN and Tor ground truth + rDNS purity learning.

Covers the VPN/Tor parts of the ipapi.is posts:
  * "Systematically detecting VPN Services" - VPN exit node enumeration is
    implemented in vpn_enumerate.py (connect to every region, record the exit
    IP). Because GitHub Actions runners cannot hold VPN subscriptions, this
    module additionally ingests provider-published server lists (Mullvad,
    NordVPN public APIs) as confirmed VPN ground truth, and the Tor consensus
    (Onionoo + bulk exit list) for Tor relays/exits.
  * "Crawling the complete IPv4 reverse DNS space" - "VPN and Tor: Learning
    From Ground Truth, Not Grepping for vpn": resolve PTR records of confirmed
    exit IPs, find candidate rDNS patterns, compute the purity score over the
    full crawl (fraction of all IPs carrying the pattern that are confirmed
    VPN/Tor), promote high-purity rules, reject low-purity ones (a hosting
    provider with thousands of VPN exits among 159,000 unrelated servers scores
    ~0.04 and is rejected; a dedicated exit domain scores near 1.0).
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
from common import (  # noqa: E402
    DATA, db_connect, http_json, int_to_ip, ip_to_int, log, meta_set,
)
import rdnsz  # noqa: E402

OUT = DATA / "out"

SCHEMA = """
CREATE TABLE IF NOT EXISTS tor_exits(
  ip INTEGER PRIMARY KEY, last_seen INTEGER, nickname TEXT, country TEXT, as_name TEXT, is_exit INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS rdns_anonymizer_ips(
  ip INTEGER PRIMARY KEY, rule TEXT, kind TEXT, ts INTEGER
);
"""

VPN_PROVIDER_META = {
    "Mullvad": {"url": "https://mullvad.net"},
    "NordVPN": {"url": "https://nordvpn.com"},
    "ProtonVPN": {"url": "https://protonvpn.com"},
    "ExpressVPN": {"url": "https://expressvpn.com"},
    "IPVanish": {"url": "https://www.ipvanish.com"},
    "Surfshark": {"url": "https://surfshark.com"},
    "PIA": {"url": "https://www.privateinternetaccess.com"},
    "Windscribe": {"url": "https://windscribe.com"},
}


# ---------------------------------------------------------------------------
# Tor
# ---------------------------------------------------------------------------
def ensure_tor_columns(con):
    cols = {r[1] for r in con.execute("PRAGMA table_info(tor_exits)")}
    for name, decl in (("nickname", "TEXT"), ("country", "TEXT"), ("as_name", "TEXT"), ("is_exit", "INTEGER DEFAULT 0")):
        if name not in cols:
            try:
                con.execute(f"ALTER TABLE tor_exits ADD COLUMN {name} {decl}")
            except Exception:  # noqa: BLE001
                pass
    con.commit()


def ingest_tor(con):
    ensure_tor_columns(con)
    now = int(time.time())
    rows = {}
    # Exit list: confirmed exit relays.
    try:
        from common import http_get
        txt = http_get("https://check.torproject.org/torbulkexitlist", cache=False).decode()
        n_exit = 0
        for line in txt.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                ip = ip_to_int(line)
            except Exception:  # noqa: BLE001
                continue
            rows[ip] = [ip, now, "", "", "", 1]
            n_exit += 1
        log(f"tor: {n_exit} exit addresses from torbulkexitlist")
    except Exception as exc:  # noqa: BLE001
        log(f"tor exit list failed: {exc}")
    # Onionoo: all running relays (exit + non-exit relays), with metadata.
    try:
        d = http_json("https://onionoo.torproject.org/details?type=relay&running=true"
                      "&fields=or_addresses,nickname,country,as_name,flags", timeout=120, cache=False)
        n_relays = 0
        for rel in d.get("relays", []):
            flags = rel.get("flags", [])
            is_exit = 1 if "Exit" in flags else 0
            for addr in rel.get("or_addresses", []):
                host = addr.rsplit(":", 1)[0].strip("[]")
                if ":" in host:
                    continue  # IPv6
                try:
                    ip = ip_to_int(host)
                except Exception:  # noqa: BLE001
                    continue
                if ip in rows:
                    rows[ip][5] = max(rows[ip][5], is_exit)
                else:
                    rows[ip] = [ip, now, rel.get("nickname", ""), (rel.get("country") or "").lower(),
                                rel.get("as_name", ""), is_exit]
                n_relays += 1
        log(f"tor: {n_relays} relay addresses from onionoo")
    except Exception as exc:  # noqa: BLE001
        log(f"tor onionoo failed: {exc}")
    con.executemany(
        """INSERT INTO tor_exits(ip,last_seen,nickname,country,as_name,is_exit) VALUES(?,?,?,?,?,?)
           ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen,
             nickname=CASE WHEN excluded.nickname!='' THEN excluded.nickname ELSE tor_exits.nickname END,
             country=CASE WHEN excluded.country!='' THEN excluded.country ELSE tor_exits.country END,
             as_name=CASE WHEN excluded.as_name!='' THEN excluded.as_name ELSE tor_exits.as_name END,
             is_exit=MAX(tor_exits.is_exit, excluded.is_exit)""", rows.values())
    con.commit()
    n = con.execute("SELECT COUNT(*) FROM tor_exits").fetchone()[0]
    meta_set(con, "tor_ingest_stats", {"ips": n, "at": now})
    log(f"tor: {n} unique relay/exit IPs in DB")
    return n


# ---------------------------------------------------------------------------
# VPN provider server lists (confirmed ground truth, no subscription needed)
# ---------------------------------------------------------------------------
def ingest_mullvad(con):
    now_ms = int(time.time() * 1000)
    d = http_json("https://api.mullvad.net/www/relays/all/", cache=False)
    rows = []
    for r in d:
        ip = r.get("ipv4_addr_in")
        if not ip or not r.get("active", True):
            continue
        try:
            n = ip_to_int(ip)
        except Exception:  # noqa: BLE001
            continue
        rows.append((n, n, "Mullvad", VPN_PROVIDER_META["Mullvad"]["url"], "vpn_server", now_ms,
                     r.get("city_name", "") or r.get("country_name", ""), (r.get("country_code") or "").upper(),
                     r.get("city_name", ""), None, None, r.get("fqdn", "")))
    con.executemany(
        """INSERT INTO vpn_exits(start,end,service,url,type,last_seen,region,country_code,city,lat,lon,hostname)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(start,end,service) DO UPDATE SET last_seen=excluded.last_seen, hostname=excluded.hostname""", rows)
    con.commit()
    log(f"vpn: Mullvad {len(rows)} servers")
    return len(rows)


def ingest_nordvpn(con):
    now_ms = int(time.time() * 1000)
    rows = []
    offset = 0
    limit = 8000
    while True:
        url = f"https://api.nordvpn.com/v1/servers?limit={limit}&offset={offset}"
        try:
            d = http_json(url, timeout=120, cache=False)
        except Exception as exc:  # noqa: BLE001
            log(f"nordvpn page {offset} failed: {exc}")
            break
        if not d:
            break
        for s in d:
            ip = s.get("station")
            if not ip:
                continue
            try:
                n = ip_to_int(ip)
            except Exception:  # noqa: BLE001
                continue
            locs = s.get("locations") or [{}]
            loc = locs[0]
            country = (loc.get("country") or {})
            city = (loc.get("city") or {})
            rows.append((n, n, "NordVPN", VPN_PROVIDER_META["NordVPN"]["url"], "vpn_server", now_ms,
                         s.get("name", ""), (country.get("code") or "").upper(),
                         city.get("name", ""), loc.get("latitude"), loc.get("longitude"),
                         s.get("hostname", "")))
        offset += len(d)
        if len(d) < limit or offset > 200000:
            break
    con.executemany(
        """INSERT INTO vpn_exits(start,end,service,url,type,last_seen,region,country_code,city,lat,lon,hostname)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(start,end,service) DO UPDATE SET last_seen=excluded.last_seen, region=excluded.region,
             country_code=excluded.country_code, city=excluded.city, lat=excluded.lat, lon=excluded.lon,
             hostname=excluded.hostname""", rows)
    con.commit()
    log(f"vpn: NordVPN {len(rows)} servers")
    return len(rows)


def ingest_pia(con):
    """PIA publishes its full server list (IP + region + country)."""
    from common import http_get
    now_ms = int(time.time() * 1000)
    raw = http_get("https://serverlist.piaservers.net/vpninfo/servers/v6", cache=False, timeout=60).decode("utf-8", "replace")
    first_line = raw.split("\n", 1)[0].strip()
    d = json.loads(first_line)
    rows = []
    for region in d.get("regions", []):
        cc = (region.get("country") or "").upper()
        name = region.get("name", "")
        servers = region.get("servers") or {}
        seen_ips = set()
        for proto, lst in servers.items():
            if not isinstance(lst, list):
                continue
            for srv in lst:
                ip = srv.get("ip")
                if not ip or ip in seen_ips:
                    continue
                seen_ips.add(ip)
                try:
                    n = ip_to_int(ip)
                except Exception:  # noqa: BLE001
                    continue
                rows.append((n, n, "PIA", VPN_PROVIDER_META["PIA"]["url"], "vpn_server", now_ms,
                             name, cc, "", None, None, srv.get("cn", "")))
    con.executemany(
        """INSERT INTO vpn_exits(start,end,service,url,type,last_seen,region,country_code,city,lat,lon,hostname)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(start,end,service) DO UPDATE SET last_seen=excluded.last_seen, region=excluded.region,
             country_code=excluded.country_code, hostname=excluded.hostname""", rows)
    con.commit()
    log(f"vpn: PIA {len(rows)} servers")
    return len(rows)


def ingest_windscribe(con):
    now_ms = int(time.time() * 1000)
    d = http_json("https://assets.windscribe.com/serverlist/openvpn/1/1", timeout=60, cache=False)
    rows = []
    for loc in d.get("data", []):
        cc = (loc.get("country_code") or "").upper()
        for node in loc.get("nodes", []):
            lat = lon = None
            gps = node.get("gps") or ""
            if "," in gps:
                try:
                    lat, lon = [float(x) for x in gps.split(",", 1)]
                except ValueError:
                    lat = lon = None
            for ipkey in ("ip", "ip2", "ip3"):
                ip = node.get(ipkey)
                if not ip:
                    continue
                try:
                    n = ip_to_int(ip)
                except Exception:  # noqa: BLE001
                    continue
                rows.append((n, n, "Windscribe", VPN_PROVIDER_META["Windscribe"]["url"], "vpn_server", now_ms,
                             loc.get("name", ""), cc, node.get("group", ""), lat, lon, node.get("hostname", "")))
    con.executemany(
        """INSERT INTO vpn_exits(start,end,service,url,type,last_seen,region,country_code,city,lat,lon,hostname)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(start,end,service) DO UPDATE SET last_seen=excluded.last_seen, region=excluded.region,
             country_code=excluded.country_code, city=excluded.city, lat=excluded.lat, lon=excluded.lon,
             hostname=excluded.hostname""", rows)
    con.commit()
    log(f"vpn: Windscribe {len(rows)} servers")
    return len(rows)


def ingest_surfshark(con):
    import socket
    now_ms = int(time.time() * 1000)
    d = http_json("https://api.surfshark.com/v4/server/clusters", timeout=60, cache=False)
    rows = []
    for cl in d:
        host = cl.get("connectionName") or ""
        if not host:
            continue
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET)
            ips = sorted({i[4][0] for i in infos})
        except Exception:  # noqa: BLE001
            continue
        for ip in ips:
            try:
                n = ip_to_int(ip)
            except Exception:  # noqa: BLE001
                continue
            rows.append((n, n, "Surfshark", VPN_PROVIDER_META["Surfshark"]["url"], "vpn_server", now_ms,
                         cl.get("country", ""), (cl.get("countryCode") or "").upper(),
                         cl.get("location", ""), None, None, host))
    con.executemany(
        """INSERT INTO vpn_exits(start,end,service,url,type,last_seen,region,country_code,city,lat,lon,hostname)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(start,end,service) DO UPDATE SET last_seen=excluded.last_seen, hostname=excluded.hostname""", rows)
    con.commit()
    log(f"vpn: Surfshark {len(rows)} server IPs from {len(d)} clusters")
    return len(rows)


def ingest_import_csv(con, path: str, service: str = "Imported"):
    """Import enumerated exit nodes produced by vpn_enumerate.py (JSON)."""
    data = json.loads(Path(path).read_text())
    rows = []
    now_ms = int(time.time() * 1000)
    url = VPN_PROVIDER_META.get(service, {}).get("url", "")
    for region, observations in data.items():
        for obs in observations:
            ip = obs[0] if isinstance(obs, list) else obs
            ts = int((obs[1] if isinstance(obs, list) and len(obs) > 1 else time.time()) * 1000)
            try:
                n = ip_to_int(ip)
            except Exception:  # noqa: BLE001
                continue
            rows.append((n, n, service, url, "exit_node", max(ts, now_ms - 1000), region, "", "", None, None, ""))
    con.executemany(
        """INSERT INTO vpn_exits(start,end,service,url,type,last_seen,region,country_code,city,lat,lon,hostname)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(start,end,service) DO UPDATE SET last_seen=excluded.last_seen, region=excluded.region""", rows)
    con.commit()
    log(f"vpn: imported {len(rows)} enumerated exit observations for {service}")
    return len(rows)


# ---------------------------------------------------------------------------
# Purity learner over the rDNS crawl
# ---------------------------------------------------------------------------
def pattern_of(hostname: str) -> list[str]:
    """Candidate rDNS patterns for a hostname.

    The blog's learner looks for "dedicated exit domains" vs "shared
    infrastructure": the registrable suffix (last 2 labels) and the last 3
    labels are the natural candidate patterns.
    """
    h = hostname.lower().strip(".")
    labels = h.split(".")
    out = []
    if len(labels) >= 2:
        out.append(".".join(labels[-2:]))
    if len(labels) >= 3:
        out.append(".".join(labels[-3:]))
    return out


def learn_purity(con, shards: list[str], min_purity: float = 0.9, min_confirmed: int = 3,
                 max_records: int = 0):
    """Learn rDNS patterns from confirmed VPN/Tor exits over the crawl."""
    t0 = time.time()
    now = int(time.time())
    # Ground truth set
    gt = {}  # ip -> kind
    for (ip,) in con.execute("SELECT ip FROM tor_exits"):
        gt[ip] = "tor"
    for s, e, svc in con.execute("SELECT start,end,service FROM vpn_exits"):
        if e - s > 4096:
            continue
        for ip in range(s, e + 1):
            gt.setdefault(ip, "vpn")
    log(f"purity: {len(gt)} confirmed VPN/Tor ground-truth IPs")

    # First pass: collect PTR hostnames of ground-truth IPs and pattern counts
    # over the full crawl.
    gt_hosts = {}       # ip -> hostname (from crawl)
    pattern_total = collections.Counter()
    pattern_gt = collections.defaultdict(set)
    gt_with_ptr = 0
    gt_tor_total = sum(1 for v in gt.values() if v == "tor")
    gt_vpn_total = sum(1 for v in gt.values() if v == "vpn")
    total_ptr = 0
    records = 0
    for path in shards:
        for ip, status, host, fcr in rdnsz.iter_records(path):
            records += 1
            if status != "has_ptr" or not host:
                continue
            total_ptr += 1
            pats = pattern_of(host)
            for p in pats:
                pattern_total[p] += 1
            if ip in gt:
                gt_with_ptr += 1
                gt_hosts[ip] = host
                for p in pats:
                    pattern_gt[p].add(ip)
            if max_records and records >= max_records:
                break
        if max_records and records >= max_records:
            break

    # "The learner resolves the PTR records of those confirmed IPs": for
    # confirmed exit IPs that are not covered by the bounded crawl shards, ask
    # DNS directly (bounded concurrency) so the ground-truth PTR coverage and
    # candidate patterns are measured on the full ground-truth set.
    missing_gt = [ip for ip in gt if ip not in gt_hosts]
    if missing_gt:
        import socket
        from concurrent.futures import ThreadPoolExecutor

        def _ptr(ip_int):
            try:
                h = socket.gethostbyaddr(int_to_ip(ip_int))[0].rstrip(".")
                return ip_int, h
            except Exception:  # noqa: BLE001
                return ip_int, ""

        socket.setdefaulttimeout(3.0)
        log(f"purity: resolving PTR live for {len(missing_gt)} ground-truth IPs not in crawl shards")
        with ThreadPoolExecutor(max_workers=128) as pool:
            for ip_int, h in pool.map(_ptr, missing_gt):
                if h:
                    gt_hosts[ip_int] = h
                    gt_with_ptr += 1
                    for p in pattern_of(h):
                        pattern_gt[p].add(ip_int)
        socket.setdefaulttimeout(None)

    # Evaluate candidate patterns.
    # The crawl may be a bounded stride sample of the address space, so the
    # internet-wide denominator is estimated as the union of confirmed exits
    # and all crawled hosts carrying the pattern (confirmed exits seen in the
    # crawl are not double counted). A dedicated exit domain scores near 1.0;
    # shared hosting with many unrelated hosts scores low and is rejected.
    promoted, rejected = [], []
    for pat, confirmed in pattern_gt.items():
        n_conf = len(confirmed)
        crawl_total = pattern_total.get(pat, 0)
        if crawl_total == 0:
            continue
        in_crawl = sum(1 for ip in confirmed if ip in gt_hosts)
        # hosts in the crawl carrying this pattern that are NOT confirmed exits
        # are the counter-evidence against purity
        unconfirmed = max(0, crawl_total - in_crawl)
        total = n_conf + unconfirmed
        if total == 0:
            continue
        purity = min(1.0, n_conf / total)
        entry = {"rule": pat, "confirmed": n_conf, "total": total, "crawl_total": crawl_total,
                 "purity": round(purity, 4)}
        if n_conf >= min_confirmed and purity >= min_purity:
            promoted.append(entry)
        elif n_conf >= 1:
            rejected.append(entry)
    promoted.sort(key=lambda x: (-x["purity"], -x["confirmed"]))
    rejected.sort(key=lambda x: -x["purity"])

    con.execute("DELETE FROM rdnz_rules WHERE kind LIKE 'anonymizer%'")
    for p in promoted:
        kind = "tor" if sum(1 for ip in pattern_gt[p["rule"]] if gt.get(ip) == "tor") >= p["confirmed"] / 2 else "vpn"
        con.execute(
            """INSERT OR REPLACE INTO rdnz_rules(rule,kind,suffix,target_country,target_region,target_city,lat,lon,
               ip_count,purity,promoted,created) VALUES(?,?,?,?,?,?,?,?,?,?,1,?)""",
            (p["rule"], f"anonymizer_{kind}", p["rule"], "", "", "", None, None, p["total"], p["purity"], now))
    con.commit()

    # Second pass: discover anonymizer IPs matching promoted rules that the
    # ground truth did not contain yet.
    promoted_rules = {p["rule"] for p in promoted}
    discovered = []
    if promoted_rules:
        for path in shards:
            for ip, status, host, fcr in rdnsz.iter_records(path):
                if status != "has_ptr" or not host:
                    continue
                pats = pattern_of(host)
                hit = next((p for p in pats if p in promoted_rules), None)
                if hit and ip not in gt:
                    discovered.append((ip, hit, "vpn" if "vpn" in hit.lower() or "mullvad" in hit.lower() or "nord" in hit.lower() else "tor", now))
        con.executemany("INSERT OR REPLACE INTO rdns_anonymizer_ips(ip,rule,kind,ts) VALUES(?,?,?,?)", discovered)
        con.commit()
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "rdns_anonymizer_ips.json").write_text(json.dumps(
        [{"ip": r[0], "rule": r[1], "kind": r[2], "ts": r[3]}
         for r in con.execute("SELECT ip,rule,kind,ts FROM rdns_anonymizer_ips")]))

    stats = {
        "ground_truth_ips": len(gt),
        "ground_truth_tor": gt_tor_total,
        "ground_truth_vpn": gt_vpn_total,
        "crawl_records": records,
        "crawl_ptr_records": total_ptr,
        "gt_with_ptr": gt_with_ptr,
        "gt_ptr_coverage_pct": round(100.0 * gt_with_ptr / len(gt), 2) if gt else 0,
        "vpn_gt_ptr_pct": round(100.0 * sum(1 for ip in gt_hosts if gt.get(ip) == "vpn") / gt_vpn_total, 2) if gt_vpn_total else 0,
        "tor_gt_ptr_pct": round(100.0 * sum(1 for ip in gt_hosts if gt.get(ip) == "tor") / gt_tor_total, 2) if gt_tor_total else 0,
        "candidate_patterns": len(pattern_gt),
        "top_candidate_patterns": [{"pattern": p, "confirmed": len(v), "crawl_total": pattern_total.get(p, 0)}
                                   for p, v in sorted(pattern_gt.items(), key=lambda kv: -len(kv[1]))[:20]],
        "promoted_rules": len(promoted),
        "rejected_rules": len(rejected),
        "discovered_anonymizer_ips": len(discovered),
        "promoted": promoted[:100],
        "rejected_top": rejected[:30],
        "seconds": round(time.time() - t0, 1),
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "rdns_purity.json").write_text(json.dumps(stats, indent=2))
    meta_set(con, "rdns_purity_stats", {k: v for k, v in stats.items() if k not in ("promoted", "rejected_top")})
    log("purity stats:", json.dumps({k: stats[k] for k in ("ground_truth_ips", "gt_with_ptr", "gt_ptr_coverage_pct",
        "candidate_patterns", "promoted_rules", "rejected_rules", "discovered_anonymizer_ips", "seconds")}))
    return stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default="ingest", choices=["ingest", "learn", "all"])
    ap.add_argument("--shards", nargs="*", default=[])
    ap.add_argument("--min-purity", type=float, default=0.9)
    ap.add_argument("--min-confirmed", type=int, default=3)
    ap.add_argument("--max-records", type=int, default=0)
    ap.add_argument("--import-json", default="")
    ap.add_argument("--import-service", default="Imported")
    ap.add_argument("--db", default=None)
    args = ap.parse_args()
    con = db_connect(args.db)
    con.executescript(SCHEMA)
    if args.mode in ("ingest", "all"):
        ingest_tor(con)
        try:
            ingest_mullvad(con)
        except Exception as exc:  # noqa: BLE001
            log(f"mullvad failed: {exc}")
        for name, fn in (("nordvpn", ingest_nordvpn), ("pia", ingest_pia),
                         ("windscribe", ingest_windscribe), ("surfshark", ingest_surfshark)):
            try:
                fn(con)
            except Exception as exc:  # noqa: BLE001
                log(f"{name} failed: {exc}")
        if args.import_json:
            ingest_import_csv(con, args.import_json, args.import_service)
    if args.mode in ("learn", "all"):
        paths = []
        for s in args.shards:
            p = Path(s)
            if p.is_dir():
                paths.extend(sorted(str(x) for x in p.glob("*.rdnsz")))
            else:
                paths.append(str(p))
        learn_purity(con, paths, args.min_purity, args.min_confirmed, args.max_records)
    con.close()


if __name__ == "__main__":
    main()
