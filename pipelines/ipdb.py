"""Read helpers over the ipdb SQLite database (IP -> WHOIS/BGP/cloud/...)."""
from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ip_to_int  # noqa: E402


def lookup_whois_v4(con: sqlite3.Connection, ip: int):
    """Most specific WHOIS record covering the IPv4 address (smallest range)."""
    row = con.execute(
        """SELECT start,end,rir,netname,name,domain,country,org_handle,abuse_email,abuse_name,
                  abuse_address,abuse_phone,created,updated,raw,source,fetched_at,type,abuser_score
           FROM whois_v4 WHERE start<=? AND end>=?
           ORDER BY (end-start) ASC LIMIT 1""", (ip, ip)).fetchone()
    if not row:
        return None
    keys = ("start", "end", "rir", "netname", "name", "domain", "country", "org_handle",
            "abuse_email", "abuse_name", "abuse_address", "abuse_phone", "created", "updated",
            "raw", "source", "fetched_at", "type", "abuser_score")
    return dict(zip(keys, row))


def lookup_whois_all_v4(con: sqlite3.Connection, ip: int):
    rows = con.execute(
        """SELECT start,end,rir,netname,name,domain,country,abuse_email,created,updated
           FROM whois_v4 WHERE start<=? AND end>=? ORDER BY (end-start) ASC""", (ip, ip)).fetchall()
    return rows


def lookup_bgp_v4(con: sqlite3.Connection, ip: int):
    row = con.execute(
        "SELECT start,end,prefix,asn FROM bgp_v4 WHERE start<=? AND end>=? ORDER BY (end-start) ASC LIMIT 1",
        (ip, ip)).fetchone()
    if not row:
        return None
    return {"start": row[0], "end": row[1], "prefix": row[2], "asn": row[3]}


def lookup_cloud_v4(con: sqlite3.Connection, ip: int):
    row = con.execute(
        """SELECT start,end,provider,domain,region,service,extra,source FROM cloud_ranges
           WHERE start<=? AND end>=? ORDER BY (end-start) ASC LIMIT 1""", (ip, ip)).fetchone()
    if not row:
        return None
    keys = ("start", "end", "provider", "domain", "region", "service", "extra", "source")
    d = dict(zip(keys, row))
    try:
        d["extra"] = json.loads(d["extra"] or "{}")
    except Exception:  # noqa: BLE001
        d["extra"] = {}
    return d


def lookup_hosting_v4(con: sqlite3.Connection, ip: int):
    row = con.execute(
        """SELECT start,end,provider,domain,source,confidence FROM hosting_ranges
           WHERE start<=? AND end>=? ORDER BY (end-start) ASC LIMIT 1""", (ip, ip)).fetchone()
    if not row:
        return None
    return {"start": row[0], "end": row[1], "provider": row[2], "domain": row[3],
            "source": row[4], "confidence": row[5]}


def lookup_asn(con: sqlite3.Connection, asn: int):
    row = con.execute(
        """SELECT asn,org,descr,country,rir,abuse,domain,type,created,updated,active,
                  abuser_score,abuser_label FROM asn WHERE asn=?""", (asn,)).fetchone()
    if not row:
        return None
    keys = ("asn", "org", "descr", "country", "rir", "abuse", "domain", "type", "created",
            "updated", "active", "abuser_score", "abuser_label")
    return dict(zip(keys, row))


def insert_hosting_range(con, start: int, end: int, provider: str, domain: str, source: str, confidence: float = 1.0):
    con.execute(
        """INSERT INTO hosting_ranges(start,end,provider,domain,source,confidence)
           VALUES(?,?,?,?,?,?)
           ON CONFLICT(start,end,provider) DO UPDATE SET
             domain=excluded.domain, source=excluded.source, confidence=excluded.confidence""",
        (start, end, provider, domain, source, confidence))
