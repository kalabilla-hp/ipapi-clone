#!/usr/bin/env python3
"""Ingest the RIR WHOIS databases (bulk dumps) into the local ipdb.

Implements the data-source side of the ipapi.is posts "Scraping WHOIS data" and
"WHOIS accuracy benchmark": the four RIRs that publish bulk WHOIS dumps (RIPE
NCC, APNIC, AFRINIC, LACNIC) are downloaded and parsed; ARIN does not publish a
database, so ARIN networks are enumerated from the delegated stats file and
resolved one-by-one through RDAP by whois_scraper.py.

Usage:
  python3 pipelines/whois_bulk.py --rirs ripe,apnic,afrinic,lacnic
  python3 pipelines/whois_bulk.py --rirs arin-delegated      # network inventory only
  python3 pipelines/whois_bulk.py --asn-only                 # aut-num + asn names
"""
from __future__ import annotations

import argparse
import gzip
import io
import json
import re
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    CACHE, DATA, UA, WORK, db_connect, extract_geofeed_urls, int_to_ip, ip_to_int, iter_gz_url, log,
    meta_set, pick_org_domain,
)

RIPE = "https://ftp.ripe.net/ripe/dbase/split/"
APNIC = "https://ftp.apnic.net/apnic/whois/"
AFRINIC = "https://ftp.afrinic.net/pub/dbase/afrinic.db.gz"
LACNIC = "https://ftp.lacnic.net/lacnic/dbase/lacnic.db.gz"
ARIN_DELEGATED = "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest"
APNIC_NATIONAL = {
    "JPNIC": "https://ftp.apnic.net/apnic/dbase/data/jpnic.db.gz",
    "KRNIC": "https://ftp.apnic.net/apnic/dbase/data/krnic.db.gz",
    "TWNIC": "https://ftp.apnic.net/apnic/dbase/data/twnic.db.gz",
}

RIR_DUMPS = {
    "ripe": [
        ("organisation", RIPE + "ripe.db.organisation.gz"),
        ("role", RIPE + "ripe.db.role.gz"),
        ("aut-num", RIPE + "ripe.db.aut-num.gz"),
        ("inetnum", RIPE + "ripe.db.inetnum.gz"),
        ("inet6num", RIPE + "ripe.db.inet6num.gz"),
    ],
    "apnic": [
        ("organisation", APNIC + "apnic.db.organisation.gz"),
        ("role", APNIC + "apnic.db.role.gz"),
        ("aut-num", APNIC + "apnic.db.aut-num.gz"),
        ("inetnum", APNIC + "apnic.db.inetnum.gz"),
        ("inet6num", APNIC + "apnic.db.inet6num.gz"),
    ],
    "afrinic": [("all", AFRINIC)],
    "lacnic": [("all", LACNIC)],
}


def parse_rpsl(lines):
    """Yield RPSL objects as dict key -> list[str] from an iterable of lines."""
    obj: dict[str, list[str]] = {}
    last_key = None
    for line in lines:
        if not line.strip():
            if obj:
                yield obj
                obj = {}
                last_key = None
            continue
        if line[0] in "#%":
            continue
        if line[0] in " \t" and last_key:
            obj[last_key][-1] += " " + line.strip()
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            k = k.strip().lower()
            v = v.strip()
            obj.setdefault(k, []).append(v)
            last_key = k
    if obj:
        yield obj


def first(obj, *keys, default=""):
    for k in keys:
        v = obj.get(k)
        if v:
            val = v[0].strip()
            if val and val not in ("********", "Not Available", "REDACTED FOR PRIVACY", "-"):
                return val
    return default


def parse_range(value: str):
    """Parse 'a.b.c.d - e.f.g.h' or CIDR into (start_int, end_int)."""
    value = value.strip()
    if " - " in value:
        a, b = value.split(" - ", 1)
        return ip_to_int(a.strip()), ip_to_int(b.strip())
    if "/" in value:
        import ipaddress
        n = ipaddress.ip_network(value, strict=False)
        return int(n.network_address), int(n.broadcast_address)
    ip = ip_to_int(value)
    return ip, ip


def parse_range_v6(value: str):
    import ipaddress
    value = value.strip()
    if " - " in value:
        a, b = value.split(" - ", 1)
        return str(ipaddress.IPv6Address(a.strip())), str(ipaddress.IPv6Address(b.strip()))
    if "/" in value:
        n = ipaddress.ip_network(value, strict=False)
        return str(n.network_address), str(n.broadcast_address)
    a = ipaddress.IPv6Address(value)
    return str(a), str(a)


def load_handles(rir: str, con) -> dict[str, dict]:
    """Load organisation/role handle metadata for a RIR from its dump."""
    handles: dict[str, dict] = {}
    for kind, url in RIR_DUMPS.get(rir, []):
        if kind not in ("organisation", "role"):
            continue
        log(f"  loading {rir} {kind} handles")
        for obj in parse_rpsl(iter_gz_url(url)):
            h = first(obj, "organisation", "nic-hdl", "role")
            if not h:
                continue
            handles[h.upper()] = {
                "name": first(obj, "org-name", "role", "person", "descr"),
                "country": first(obj, "country"),
                "abuse_email": first(obj, "abuse-mailbox", "e-mail", "email"),
                "address": " ".join(obj.get("address", [])[:3])[:200],
                "phone": first(obj, "phone"),
                "descr": first(obj, "descr"),
                "raw": json.dumps(obj)[:400],
            }
    return handles


def store_inet(con, rows: list[tuple]):
    if not rows:
        return
    con.executemany(
        """INSERT INTO whois_v4(start,end,rir,netname,name,domain,country,city,org_handle,
           abuse_email,abuse_name,abuse_address,abuse_phone,created,updated,raw,source,fetched_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(start,end,rir) DO UPDATE SET
             netname=excluded.netname, name=excluded.name, domain=excluded.domain,
             country=excluded.country, city=COALESCE(NULLIF(excluded.city,''),whois_v4.city),
             org_handle=excluded.org_handle,
             abuse_email=excluded.abuse_email, abuse_name=excluded.abuse_name,
             abuse_address=excluded.abuse_address, abuse_phone=excluded.abuse_phone,
             created=excluded.created, updated=excluded.updated, raw=excluded.raw,
             source=excluded.source, fetched_at=excluded.fetched_at""",
        rows,
    )


def store_inet6(con, rows: list[tuple]):
    if not rows:
        return
    con.executemany(
        """INSERT INTO whois_v6(start,end,rir,netname,name,domain,country,city,org_handle,
           abuse_email,abuse_name,abuse_address,abuse_phone,created,updated,raw,source,fetched_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(start,end,rir) DO UPDATE SET
             netname=excluded.netname, name=excluded.name, domain=excluded.domain,
             country=excluded.country, city=COALESCE(NULLIF(excluded.city,''),whois_v6.city),
             org_handle=excluded.org_handle,
             abuse_email=excluded.abuse_email, abuse_name=excluded.abuse_name,
             abuse_address=excluded.abuse_address, abuse_phone=excluded.abuse_phone,
             created=excluded.created, updated=excluded.updated, raw=excluded.raw,
             source=excluded.source, fetched_at=excluded.fetched_at""",
        rows,
    )


def store_asn(con, rows: list[tuple]):
    if not rows:
        return
    con.executemany(
        """INSERT INTO asn(asn,org,descr,country,rir,abuse,domain,created,updated,active)
           VALUES(?,?,?,?,?,?,?,?,?,0)
           ON CONFLICT(asn) DO UPDATE SET
             org=COALESCE(NULLIF(excluded.org,''),asn.org),
             descr=COALESCE(NULLIF(excluded.descr,''),asn.descr),
             country=COALESCE(NULLIF(excluded.country,''),asn.country),
             rir=COALESCE(NULLIF(excluded.rir,''),asn.rir),
             abuse=COALESCE(NULLIF(excluded.abuse,''),asn.abuse),
             domain=COALESCE(NULLIF(excluded.domain,''),asn.domain),
             created=COALESCE(NULLIF(excluded.created,''),asn.created),
             updated=COALESCE(NULLIF(excluded.updated,''),asn.updated)""",
        rows,
    )


PLACEHOLDER_PATTERNS = (
    "not managed by", "internet assigned numbers authority", "iana-blk", "the whole ipv4",
    "reserved for", "unallocated", "available for assignment", "private use", "loopback",
    "multicast", "documentation", "test-net", "example", "non-ripe-ncc-managed",
    "non-apnic-managed", "non-lacnic", "non-afrinic", "ietf protocol assignments",
    "iana special", "shared address space", "this network", "future use",
)


def is_placeholder_record(netname: str, *names: str) -> bool:
    """RIR dumps contain placeholder objects for space they do not manage
    (e.g. RIPE's "IPv4 address block not managed by the RIPE NCC" covering
    ARIN space). They must not count as WHOIS coverage."""
    text = " ".join([netname or ""] + [n or "" for n in names]).lower()
    return any(p in text for p in PLACEHOLDER_PATTERNS)


def is_placeholder_range(start: int, end: int) -> bool:
    """RIR dumps contain a placeholder object for 0.0.0.0/0 or 0/8+."""
    return start == 0 and end > 0x00FFFFFF


def parse_date(s: str) -> str:
    if not s:
        return ""
    m = re.match(r"(\d{4})-?(\d{2})-?(\d{2})", s)
    if m:
        return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    m = re.match(r"(\d{4})(\d{2})(\d{2})", s)
    if m:
        return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    return s[:10]


def ingest_rpsl_rir(rir: str, con, limit_nets: int = 0, nets_only: bool = False):
    handles = {} if nets_only else load_handles(rir, con)
    now = int(time.time())
    if rir == "ripe":
        files = [("inetnum", RIPE + "ripe.db.inetnum.gz"), ("inet6num", RIPE + "ripe.db.inet6num.gz")]
        if not nets_only:
            files = [("aut-num", RIPE + "ripe.db.aut-num.gz")] + files
    elif rir == "apnic":
        files = [("inetnum", APNIC + "apnic.db.inetnum.gz"), ("inet6num", APNIC + "apnic.db.inet6num.gz")]
        if not nets_only:
            files = [("aut-num", APNIC + "apnic.db.aut-num.gz")] + files
    elif rir == "afrinic":
        files = [("all", AFRINIC)]
    else:
        raise ValueError(rir)

    counts = {"inetnum": 0, "inet6num": 0, "aut-num": 0}
    for kind, url in files:
        log(f"streaming {rir} {kind} from {url}")
        batch_v4, batch_v6, batch_asn, geofeed_rows = [], [], [], []
        n = 0
        for obj in parse_rpsl(iter_gz_url(url)):
            if kind == "all":
                if "inetnum" in obj and first(obj, "inetnum"):
                    objtype = "inetnum"
                elif "inet6num" in obj and first(obj, "inet6num"):
                    objtype = "inet6num"
                elif "aut-num" in obj and first(obj, "aut-num"):
                    objtype = "aut-num"
                else:
                    continue
            elif kind in ("inetnum", "inet6num", "aut-num"):
                # the dump is already split per object class; objects of another
                # class (rare) are skipped by checking the key is present
                if kind not in obj:
                    continue
                objtype = kind
            else:
                continue
            if objtype == "inetnum":
                raw_rng = first(obj, "inetnum")
                if not raw_rng:
                    continue
                try:
                    start, end = parse_range(raw_rng)
                except Exception:  # noqa: BLE001
                    continue
                if is_placeholder_range(start, end):
                    continue
                handle = first(obj, "org", "owner-c", "admin-c").upper()
                h = handles.get(handle, {})
                name = first(obj, "owner", "org-name", "descr") or h.get("name", "")
                if not name:
                    name = h.get("name", "")
                # APNIC/RIPE: descr lines often hold the organisation name when
                # there is no org handle; prefer the resolved organisation name.
                descrs = obj.get("descr", [])
                if h.get("name"):
                    name = h["name"]
                elif descrs:
                    name = descrs[0]
                netname = first(obj, "netname")
                if is_placeholder_record(netname, name, " ".join(descrs)):
                    continue
                country = first(obj, "country") or h.get("country", "")
                h_abuse = handles.get(first(obj, "abuse-c").upper(), {})
                abuse_email = (first(obj, "abuse-mailbox", "e-mail") or h.get("abuse_email", "")
                               or h_abuse.get("abuse_email", ""))
                if not abuse_email:
                    for d in obj.get("remarks", []) + descrs:
                        m = re.search(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", d)
                        if m:
                            abuse_email = m.group(0)
                            break
                rec = {
                    "name": name, "abuse_email": abuse_email,
                    "raw": " ".join(f"{k}: {v}" for k, v in obj.items())[:400],
                }
                domain = pick_org_domain(rec)
                for u in extract_geofeed_urls(obj.get("remarks", []) + descrs):
                    geofeed_rows.append((u, start, end, rir.upper()))
                batch_v4.append((
                    start, end, rir.upper(), netname, name[:200], domain, country[:2].upper(), "",
                    handle, abuse_email[:200],
                    (h_abuse.get("name") or h.get("name", ""))[:200],
                    (h_abuse.get("address") or h.get("address", ""))[:250],
                    (h_abuse.get("phone") or h.get("phone", ""))[:60], parse_date(first(obj, "created")),
                    parse_date(first(obj, "last-modified", "changed")),
                    rec["raw"], rir, now,
                ))
                counts["inetnum"] += 1
                n += 1
            elif objtype == "inet6num":
                raw_rng = first(obj, "inet6num")
                if not raw_rng:
                    continue
                try:
                    start, end = parse_range_v6(raw_rng)
                except Exception:  # noqa: BLE001
                    continue
                handle = first(obj, "org", "owner-c", "admin-c").upper()
                h = handles.get(handle, {})
                name = h.get("name") or first(obj, "owner", "descr")
                batch_v6.append((
                    start, end, rir.upper(), first(obj, "netname"), name[:200],
                    pick_org_domain({"abuse_email": h.get("abuse_email", ""), "raw": ""}),
                    (first(obj, "country") or h.get("country", ""))[:2].upper(), "", handle,
                    h.get("abuse_email", "")[:200], h.get("name", "")[:200],
                    h.get("address", "")[:250], h.get("phone", "")[:60],
                    parse_date(first(obj, "created")),
                    parse_date(first(obj, "last-modified", "changed")),
                    json.dumps(obj)[:400], rir, now,
                ))
                counts["inet6num"] += 1
                n += 1
            elif objtype == "aut-num":
                asn_raw = first(obj, "aut-num").upper().replace("AS", "")
                if not asn_raw.isdigit():
                    continue
                handle = first(obj, "org").upper()
                h = handles.get(handle, {})
                org = h.get("name") or first(obj, "owner", "as-name", "descr")
                descr = " ".join(obj.get("descr", [])[:2]) or first(obj, "as-name")
                abuse = first(obj, "abuse-mailbox") or h.get("abuse_email", "")
                rec = {"abuse_email": abuse, "raw": ""}
                batch_asn.append((
                    int(asn_raw), org[:200], descr[:250],
                    (first(obj, "country") or h.get("country", "")).lower()[:2],
                    rir.upper(), abuse[:200], pick_org_domain(rec),
                    parse_date(first(obj, "created")),
                    parse_date(first(obj, "last-modified", "changed")),
                ))
                counts["aut-num"] += 1
            if len(batch_v4) >= 5000:
                store_inet(con, batch_v4); batch_v4 = []
            if len(batch_v6) >= 2000:
                store_inet6(con, batch_v6); batch_v6 = []
            if len(batch_asn) >= 2000:
                store_asn(con, batch_asn); batch_asn = []
            if len(geofeed_rows) >= 2000:
                con.executemany("INSERT OR IGNORE INTO geofeeds VALUES(?,?,?,?)", geofeed_rows); geofeed_rows = []
            if limit_nets and n >= limit_nets:
                break
        store_inet(con, batch_v4); store_inet6(con, batch_v6); store_asn(con, batch_asn)
        if geofeed_rows:
            con.executemany("INSERT OR IGNORE INTO geofeeds VALUES(?,?,?,?)", geofeed_rows)
        con.commit()
        log(f"  {rir} {kind}: cumulative {counts}")
    meta_set(con, f"whois_bulk_{rir}_at", int(time.time()))
    return counts


def ingest_lacnic(con, limit_nets: int = 0):
    """LACNIC uses its own object format (owner/ownerid instead of RPSL orgs)."""
    log("streaming lacnic full database")
    now = int(time.time())
    batch_v4, batch_v6, batch_asn, geofeed_rows = [], [], [], []
    counts = {"inetnum": 0, "inet6num": 0, "aut-num": 0}
    n = 0
    for obj in parse_rpsl(iter_gz_url(LACNIC)):
        if "inetnum" in obj:
            raw_rng = first(obj, "inetnum")
            try:
                start, end = parse_range(raw_rng)
            except Exception:  # noqa: BLE001
                continue
            if is_placeholder_range(start, end):
                continue
            owner = first(obj, "owner", "responsible")
            if is_placeholder_record("", owner, " ".join(obj.get("descr", []))):
                continue
            abuse = first(obj, "abuse-mailbox", "e-mail")
            raw = " ".join(f"{k}: {v}" for k, v in obj.items())[:400]
            for u in extract_geofeed_urls(obj.get("remarks", [])):
                geofeed_rows.append((u, start, end, "LACNIC"))
            batch_v4.append((
                start, end, "LACNIC", "", owner[:200],
                pick_org_domain({"abuse_email": abuse, "raw": raw}), first(obj, "country")[:2].upper(),
                first(obj, "city")[:100],
                first(obj, "ownerid").upper(), abuse[:200], owner[:200], first(obj, "address")[:250],
                first(obj, "phone")[:60], parse_date(first(obj, "created")),
                parse_date(first(obj, "changed")), raw, "lacnic", now,
            ))
            counts["inetnum"] += 1; n += 1
        elif "inet6num" in obj:
            raw_rng = first(obj, "inet6num")
            try:
                start, end = parse_range_v6(raw_rng)
            except Exception:  # noqa: BLE001
                continue
            owner = first(obj, "owner", "responsible")
            batch_v6.append((
                start, end, "LACNIC", "", owner[:200],
                pick_org_domain({"abuse_email": first(obj, "e-mail"), "raw": ""}),
                first(obj, "country")[:2].upper(), first(obj, "city")[:100], first(obj, "ownerid").upper(),
                first(obj, "e-mail")[:200], owner[:200], "", "", parse_date(first(obj, "created")),
                parse_date(first(obj, "changed")), json.dumps(obj)[:400], "lacnic", now,
            ))
            counts["inet6num"] += 1; n += 1
        elif "aut-num" in obj:
            asn_raw = first(obj, "aut-num").upper().replace("AS", "")
            if not asn_raw.isdigit():
                continue
            owner = first(obj, "owner", "responsible")
            abuse = first(obj, "abuse-mailbox", "e-mail")
            batch_asn.append((
                int(asn_raw), owner[:200], first(obj, "owner")[:250],
                first(obj, "country").lower()[:2], "LACNIC", abuse[:200],
                pick_org_domain({"abuse_email": abuse, "raw": ""}),
                parse_date(first(obj, "created")), parse_date(first(obj, "changed")),
            ))
            counts["aut-num"] += 1
        if len(batch_v4) >= 5000:
            store_inet(con, batch_v4); batch_v4 = []
        if len(batch_v6) >= 2000:
            store_inet6(con, batch_v6); batch_v6 = []
        if len(batch_asn) >= 2000:
            store_asn(con, batch_asn); batch_asn = []
        if len(geofeed_rows) >= 2000:
            con.executemany("INSERT OR IGNORE INTO geofeeds VALUES(?,?,?,?)", geofeed_rows); geofeed_rows = []
        if limit_nets and n >= limit_nets:
            break
    store_inet(con, batch_v4); store_inet6(con, batch_v6); store_asn(con, batch_asn)
    if geofeed_rows:
        con.executemany("INSERT OR IGNORE INTO geofeeds VALUES(?,?,?,?)", geofeed_rows)
    con.commit()
    meta_set(con, "whois_bulk_lacnic_at", int(time.time()))
    log(f"  lacnic: {counts}")
    return counts


def ingest_arin_delegated(con):
    """ARIN has no bulk WHOIS database. Enumerate its IPv4 networks from the
    delegated stats file so the RDAP scraper knows what to query."""
    log("streaming ARIN delegated stats")
    con.execute("CREATE TABLE IF NOT EXISTS arin_targets(start INTEGER PRIMARY KEY, end INTEGER, count INTEGER, status TEXT)")
    rows = []
    for line in iter_gz_url(ARIN_DELEGATED):
        if line.startswith("#") or "|" not in line:
            continue
        parts = line.split("|")
        if len(parts) < 7:
            continue
        rir, rectype, start, count, date, status = parts[1], parts[2], parts[3], parts[4], parts[5], parts[6]
        if rir != "arin":
            continue
        if rectype == "ipv4" and start != "*":
            try:
                a = ip_to_int(start); c = int(count)
            except Exception:  # noqa: BLE001
                continue
            rows.append((a, a + c - 1, c, status))
        elif rectype == "asn" and start != "*" and start.isdigit():
            rows.append(("asn", int(start), 1, status))
        if len(rows) >= 5000:
            con.executemany("INSERT OR IGNORE INTO arin_targets VALUES(?,?,?,?)",
                            [r for r in rows if r[0] != "asn"])
            asn_rows = [(r[1], "", "", "US", "ARIN", "", "", "", "") for r in rows if r[0] == "asn"]
            store_asn(con, asn_rows)
            rows = []
    con.executemany("INSERT OR IGNORE INTO arin_targets VALUES(?,?,?,?)", [r for r in rows if r[0] != "asn"])
    store_asn(con, [(r[1], "", "", "US", "ARIN", "", "", "", "") for r in rows if r[0] == "asn"])
    con.commit()
    n = con.execute("SELECT COUNT(*) FROM arin_targets").fetchone()[0]
    meta_set(con, "arin_targets_count", n)
    log(f"  ARIN networks enumerated: {n}")
    return n


def ingest_apnic_national(con):
    """National registry dumps mirrored by APNIC (JPNIC, KRNIC, TWNIC).

    These use the same RPSL object format but carry the organisation name in
    descr instead of an org handle (the "non-standard formats" highlighted in
    the 2025 WHOIS accuracy benchmark post).
    """
    now = int(time.time())
    total = 0
    for rir, url in APNIC_NATIONAL.items():
        log(f"streaming {rir} national dump from {url}")
        batch, geofeed_rows = [], []
        n = 0
        for obj in parse_rpsl(iter_gz_url(url)):
            if "inetnum" not in obj:
                continue
            raw_rng = first(obj, "inetnum")
            try:
                start, end = parse_range(raw_rng)
            except Exception:  # noqa: BLE001
                continue
            if is_placeholder_range(start, end):
                continue
            descrs = obj.get("descr", [])
            name = descrs[0] if descrs else first(obj, "netname")
            if is_placeholder_record(first(obj, "netname"), name, " ".join(descrs)):
                continue
            raw = " ".join(f"{k}: {v}" for k, v in obj.items())[:400]
            abuse = first(obj, "abuse-mailbox", "e-mail")
            if not abuse:
                for d in descrs:
                    m = re.search(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", d)
                    if m:
                        abuse = m.group(0)
                        break
            for u in extract_geofeed_urls(obj.get("remarks", [])):
                geofeed_rows.append((u, start, end, rir))
            batch.append((
                start, end, rir, first(obj, "netname"), name[:200],
                pick_org_domain({"abuse_email": abuse, "raw": raw}), first(obj, "country")[:2].upper(), "",
                first(obj, "admin-c").upper(), abuse[:200], name[:200], "", "",
                parse_date(first(obj, "created")), parse_date(first(obj, "last-modified")),
                raw, "apnic-national", now,
            ))
            n += 1
            if len(batch) >= 5000:
                store_inet(con, batch); batch = []
            if len(geofeed_rows) >= 2000:
                con.executemany("INSERT OR IGNORE INTO geofeeds VALUES(?,?,?,?)", geofeed_rows); geofeed_rows = []
        store_inet(con, batch)
        if geofeed_rows:
            con.executemany("INSERT OR IGNORE INTO geofeeds VALUES(?,?,?,?)", geofeed_rows)
        con.commit()
        total += n
        log(f"  {rir}: {n} inetnum objects")
    return total


def ingest_apnic_asnames(con):
    """ASN descriptions from the APNIC BGP summary (thyme.apnic.net data-ASnet)."""
    log("loading ASN descriptions from thyme.apnic.net data-ASnet")
    rows = []
    for line in iter_gz_url("https://thyme.apnic.net/current/data-ASnet"):
        m = re.match(r"^\s*(\d+)\s+\d+\s+\d+\s+\d+\s+(.+?)\s*$", line)
        if not m:
            continue
        asn = int(m.group(1)); descr = m.group(2)
        # "AMAZON-02 - Amazon.com, Inc., US"
        org = descr
        country = ""
        mm = re.match(r"^(.*),\s*([A-Z]{2})$", descr)
        if mm:
            org, country = mm.group(1), mm.group(2).lower()
        org = org.split(" - ", 1)[-1].strip() if " - " in org else org.strip()
        rows.append((asn, org[:200], descr[:250], country, "", "", "", "", "", 1))
        if len(rows) >= 2000:
            con.executemany(
                """INSERT INTO asn(asn,org,descr,country,rir,abuse,domain,created,updated,active)
                   VALUES(?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(asn) DO UPDATE SET
                     org=COALESCE(NULLIF(asn.org,''),excluded.org),
                     descr=COALESCE(NULLIF(asn.descr,''),excluded.descr),
                     country=COALESCE(NULLIF(asn.country,''),excluded.country),
                     active=1""", rows)
            rows = []
    if rows:
        con.executemany(
            """INSERT INTO asn(asn,org,descr,country,rir,abuse,domain,created,updated,active)
               VALUES(?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(asn) DO UPDATE SET
                 org=COALESCE(NULLIF(asn.org,''),excluded.org),
                 descr=COALESCE(NULLIF(asn.descr,''),excluded.descr),
                 country=COALESCE(NULLIF(asn.country,''),excluded.country),
                 active=1""", rows)
    con.commit()
    log(f"  ASN rows: {con.execute('SELECT COUNT(*) FROM asn').fetchone()[0]}")


def ingest_rdap_file(con, path: str):
    """Ingest RDAP enumeration records (JSONL.gz) produced by rdap_enumerate.py."""
    import gzip as _gzip
    import json as _json
    log(f"ingesting RDAP enumeration records from {path}")
    now = int(time.time())
    n = 0
    batch = []
    geo = []
    with _gzip.open(path, "rt", encoding="utf-8") as f:
        for line in f:
            try:
                r = _json.loads(line)
            except Exception:  # noqa: BLE001
                continue
            try:
                start = ip_to_int(r["start"]); end = ip_to_int(r["end"])
            except Exception:  # noqa: BLE001
                continue
            batch.append((
                start, end, (r.get("rir") or "RDAP").upper(), r.get("netname", ""), r.get("name", ""),
                r.get("domain", ""), (r.get("country") or "")[:2].upper(), r.get("city", ""),
                r.get("org_handle", ""), r.get("abuse_email", ""), r.get("abuse_name", ""),
                r.get("abuse_address", ""), r.get("abuse_phone", ""), r.get("created", ""),
                r.get("updated", ""), (r.get("raw") or "")[:400], "rdap-enum", now,
            ))
            if r.get("geofeed"):
                for u in str(r["geofeed"]).split(","):
                    u = u.strip()
                    if u.startswith("http"):
                        geo.append((u, start, end, (r.get("rir") or "RDAP").upper()))
            n += 1
            if len(batch) >= 5000:
                store_inet(con, batch); batch = []
            if len(geo) >= 2000:
                con.executemany("INSERT OR IGNORE INTO geofeeds VALUES(?,?,?,?)", geo); geo = []
    store_inet(con, batch)
    if geo:
        con.executemany("INSERT OR IGNORE INTO geofeeds VALUES(?,?,?,?)", geo)
    con.commit()
    log(f"  ingested {n} RDAP enumeration records")
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rirs", default="ripe,apnic,afrinic,lacnic,apnic-national,arin-delegated,apnic-asnames")
    ap.add_argument("--limit-nets", type=int, default=0)
    ap.add_argument("--asn-only", action="store_true")
    ap.add_argument("--rdap-file", default="", help="JSONL.gz from rdap_enumerate.py to ingest")
    ap.add_argument("--db", default=None)
    args = ap.parse_args()
    con = db_connect(args.db)
    t0 = time.time()
    if args.rdap_file:
        ingest_rdap_file(con, args.rdap_file)
    failed = []
    for rir in args.rirs.split(","):
        rir = rir.strip()
        if not rir:
            continue
        try:
            if rir == "arin-delegated":
                ingest_arin_delegated(con)
            elif rir == "apnic-asnames":
                ingest_apnic_asnames(con)
            elif rir == "apnic-national":
                ingest_apnic_national(con)
            elif rir == "lacnic":
                ingest_lacnic(con, limit_nets=args.limit_nets)
            elif rir in ("ripe", "apnic", "afrinic"):
                ingest_rpsl_rir(rir, con, limit_nets=args.limit_nets)
            else:
                log(f"unknown rir {rir}")
        except Exception as exc:  # noqa: BLE001
            log(f"ERROR ingesting {rir}: {exc}")
            failed.append(rir)
    if failed:
        log(f"failed RIRs: {failed}")
    stats = {
        "whois_v4": con.execute("SELECT COUNT(*) FROM whois_v4").fetchone()[0],
        "whois_v6": con.execute("SELECT COUNT(*) FROM whois_v6").fetchone()[0],
        "asn": con.execute("SELECT COUNT(*) FROM asn").fetchone()[0],
        "seconds": round(time.time() - t0, 1),
    }
    meta_set(con, "whois_bulk_stats", stats)
    log("done", stats)
    con.close()


if __name__ == "__main__":
    main()
