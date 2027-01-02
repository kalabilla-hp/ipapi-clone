#!/usr/bin/env python3
"""Export the ipdb sample database into a D1-friendly SQL file for the Worker API.

D1's free plan allows 100,000 rows written per day, so the ~3.9M records cannot
be imported row-per-record. Instead records are packed into bucket rows:

  * small records (range fully inside one /24) are grouped into one D1 row per
    /16 bucket:  "b:<a.b>" -> "<header json>\\n<payload>"
      header: {"s": {"<sub24>": [offset, length], ...}}
      payload: concatenated JSON slices, one per /24, each an object
               {"whois": [...], "geo": [...], ...} of compact record arrays
  * larger records (spanning a /24) are grouped per /12 bucket:
      "g:<int20>" -> JSON object {"whois": [...], ...}
  * ASNs and ASN prefixes are chunked 256 per row:
      "a:<asn>>8>", "p:<asn>>8>"
  * country metadata is embedded in the Worker bundle (src/countries.js)

Total rows written: ~37k, well below the free-tier daily write limit; each
lookup reads 3-4 rows and parses only a few KB of JSON.

Usage:
  python3 pipelines/export_worker_data.py [--db data/ipdb.sqlite.gz] [--out worker/data.sql]
"""
from __future__ import annotations

import argparse
import gzip
import json
import os
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# (table name in worker, SQL select, has range start/end as first two cols)
TABLES = [
    ("whois", "select start,end,coalesce(rir,''),coalesce(netname,''),coalesce(name,''),coalesce(domain,''),"
              "coalesce(country,''),coalesce(city,''),coalesce(org_handle,''),coalesce(abuse_email,''),"
              "coalesce(abuse_name,''),coalesce(abuse_address,''),coalesce(abuse_phone,''),coalesce(created,''),"
              "coalesce(updated,''),coalesce(raw,''),coalesce(type,''),coalesce(abuser_score,0),coalesce(abuser_label,'') "
              "from whois_v4", True),
    ("hosting", "select start,end,coalesce(provider,''),coalesce(domain,''),coalesce(source,''),coalesce(confidence,0) from hosting_ranges", True),
    ("geo", "select start,end,coalesce(country_code,''),coalesce(region,''),coalesce(city,''),lat,lon,"
            "coalesce(granularity,''),coalesce(tier,''),coalesce(weight,0),coalesce(ip_count,0),coalesce(rule,''),coalesce(accuracy,'LOW') "
            "from geo_networks", True),
    ("rdns", "select ip,status,coalesce(hostname,''),coalesce(fcrdns,0) from rdns", False),
    ("vpn", "select start,end,coalesce(service,''),coalesce(url,''),coalesce(type,''),coalesce(last_seen,0),coalesce(region,''),"
            "coalesce(country_code,''),coalesce(city,''),lat,lon,coalesce(hostname,'') from vpn_exits", True),
    ("tor", "select ip,coalesce(last_seen,0),coalesce(nickname,''),coalesce(country,''),coalesce(as_name,''),coalesce(is_exit,0) from tor_exits", False),
    ("abuse", "select start,end,coalesce(sources,0),coalesce(feeds,'') from abuse_intervals", True),
    ("crawlers", "select start,end,coalesce(name,''),coalesce(source,'') from crawlers", True),
    ("cloud", "select start,end,coalesce(provider,''),coalesce(domain,''),coalesce(region,''),coalesce(service,''),"
              "coalesce(extra,'{}'),coalesce(source,'') from cloud_ranges", True),
    ("anon", "select ip,coalesce(rule,''),coalesce(kind,''),coalesce(ts,0) from rdns_anonymizer_ips", False),
    ("proxy", "select start,end,coalesce(feed,'') from proxy_ranges", True),
]


def table_exists(con, name):
    return con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def sql_quote(s: str) -> str:
    return "'" + s.replace("\x00", "").replace("'", "''") + "'"


class SqlWriter:
    def __init__(self, path: Path):
        self.f = open(path, "w", encoding="utf-8", buffering=1 << 20)
        self.pending = []
        self.pending_bytes = 0
        self.rows = 0

    def add(self, key: str, value: str):
        entry = f"({sql_quote(key)},{sql_quote(value)})"
        if self.pending and self.pending_bytes + len(entry) > 85_000:
            self.flush()
        self.pending.append(entry)
        self.pending_bytes += len(entry) + 1
        self.rows += 1
        if self.pending_bytes >= 85_000:
            self.flush()

    def flush(self):
        if not self.pending:
            return
        self.f.write("INSERT OR REPLACE INTO kv(k,v) VALUES " + ",".join(self.pending) + ";\n")
        self.pending = []
        self.pending_bytes = 0

    def close(self):
        self.flush()
        self.f.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=str(ROOT / "data" / "ipdb.sqlite.gz"))
    ap.add_argument("--out", default=str(ROOT / "worker" / "data.sql"))
    ap.add_argument("--countries-js", default=str(ROOT / "worker" / "src" / "countries.js"))
    ap.add_argument("--only-bgp", action="store_true", help="only export the per-/10 BGP route buckets (n:<b10>)")
    args = ap.parse_args()
    tmpdir = tempfile.mkdtemp(prefix="workerexport-")
    if args.only_bgp:
        # compact per-IP route lookup: one row per /10 (n:<b10>) with the
        # prefixes overlapping that /10; small enough to import on its own
        src = Path(args.db)
        if str(src).endswith(".gz"):
            db_path = Path(tmpdir) / "ipdb.sqlite"
            with gzip.open(src, "rb") as fi, open(db_path, "wb") as fo:
                shutil.copyfileobj(fi, fo)
        else:
            db_path = src
        con = sqlite3.connect(str(db_path))
        buckets = {}
        for start, end, prefix, asn in con.execute("SELECT start,end,prefix,asn FROM bgp_v4"):
            js = json.dumps([start, end, prefix, asn], separators=(",", ":"))
            f10 = start >> 22
            l10 = min(end >> 22, f10 + 1023)
            for b in range(f10, l10 + 1):
                buckets.setdefault(b, []).append(js)
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        w = SqlWriter(out)
        w.f.write("CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT NOT NULL);\n")
        for b, arr in buckets.items():
            w.add(f"n:{b}", "[" + ",".join(arr) + "]")
        w.close()
        con.close()
        shutil.rmtree(tmpdir, ignore_errors=True)
        print(f"bgp rows: {w.rows}, SQL size: {out.stat().st_size/1e6:.2f} MB")
        return
    src = Path(args.db)
    if str(src).endswith(".gz"):
        db_path = Path(tmpdir) / "ipdb.sqlite"
        with gzip.open(src, "rb") as fi, open(db_path, "wb") as fo:
            shutil.copyfileobj(fi, fo)
    else:
        db_path = src
    con = sqlite3.connect(str(db_path))
    work = sqlite3.connect(str(Path(tmpdir) / "entries.sqlite"))
    work.execute("PRAGMA journal_mode=OFF")
    work.execute("PRAGMA synchronous=OFF")
    work.execute("CREATE TABLE entries(kind INTEGER, b INTEGER, sub INTEGER, tbl TEXT, js TEXT)")
    counts = {}
    batch = []
    total_records = 0
    for name, sql, has_range in TABLES:
        tname = {"whois": "whois_v4", "wc": "whois_country", "hosting": "hosting_ranges",
                 "geo": "geo_networks", "rdns": "rdns", "vpn": "vpn_exits", "tor": "tor_exits",
                 "abuse": "abuse_intervals", "crawlers": "crawlers", "cloud": "cloud_ranges",
                 "anon": "rdns_anonymizer_ips", "proxy": "proxy_ranges"}[name]
        if not table_exists(con, tname):
            print(f"skip missing table {tname}")
            continue
        n = 0
        for row in con.execute(sql):
            if has_range:
                start = row[0] or 0
                end = row[1] if row[1] is not None else start
                if end < start:
                    end = start
            else:
                start = row[0] or 0
                end = start
            js = json.dumps(list(row), separators=(",", ":"), ensure_ascii=False)
            if (start >> 8) == (end >> 8):
                batch.append((0, start >> 16, (start >> 8) & 0xFF, name, js))
            else:
                f14 = start >> 18
                l14 = min(end >> 18, f14 + 16383)
                for b14 in range(f14, l14 + 1):
                    batch.append((1, b14, 0, name, js))
            n += 1
            total_records += 1
            if len(batch) >= 20000:
                work.executemany("INSERT INTO entries VALUES(?,?,?,?,?)", batch)
                batch = []
        counts[name] = n
        print(f"{name:9s} records={n}")
    if batch:
        work.executemany("INSERT INTO entries VALUES(?,?,?,?,?)", batch)
    work.commit()
    print(f"total records={total_records}")
    work.execute("CREATE INDEX idx_small ON entries(kind, b, sub, tbl)")
    work.commit()

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    w = SqlWriter(out)
    w.f.write("CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT NOT NULL);\n")

    # ---- small records: /16 bucket rows with /24 slices, split into <=45KB parts
    cur = work.execute("SELECT b, sub, tbl, js FROM entries WHERE kind=0 ORDER BY b, sub, tbl")
    rows_written = 0
    part_rows = 0
    while True:
        chunk = cur.fetchmany(50000)
        if not chunk:
            break
        i = 0
        while i < len(chunk):
            b16 = chunk[i][0]
            slices = []
            while i < len(chunk) and chunk[i][0] == b16:
                sub = chunk[i][1]
                obj = {}
                while i < len(chunk) and chunk[i][0] == b16 and chunk[i][1] == sub:
                    tbl = chunk[i][2]
                    obj.setdefault(tbl, []).append(chunk[i][3])
                    i += 1
                slices.append((sub, json.dumps(obj, separators=(",", ":"), ensure_ascii=False)))
            # pack slices into parts of at most 45,000 payload bytes
            parts = []
            cur_payload = []
            cur_len = 0
            header = {}
            for sub, sjson in slices:
                if cur_payload and cur_len + len(sjson) > 45000:
                    parts.append("".join(cur_payload))
                    cur_payload = []
                    cur_len = 0
                part_idx = len(parts)
                header[str(sub)] = [part_idx, cur_len, len(sjson)]
                cur_payload.append(sjson)
                cur_len += len(sjson)
            if cur_payload:
                parts.append("".join(cur_payload))
            base_key = f"b:{(b16 >> 8) & 255}.{b16 & 255}"
            hjson = json.dumps({"s": header}, separators=(",", ":"))
            w.add(base_key, hjson + "\n" + parts[0])
            rows_written += 1
            for pi in range(1, len(parts)):
                w.add(f"{base_key}:{pi}", parts[pi])
                part_rows += 1
    print(f"small bucket rows: {rows_written} (+{part_rows} part rows)")

    # ---- big records: one row per /12 bucket
    cur = work.execute("SELECT b, tbl, js FROM entries WHERE kind=1 ORDER BY b, tbl")
    rows_big = 0
    while True:
        chunk = cur.fetchmany(50000)
        if not chunk:
            break
        i = 0
        while i < len(chunk):
            b12 = chunk[i][0]
            obj = {}
            while i < len(chunk) and chunk[i][0] == b12:
                tbl = chunk[i][1]
                obj.setdefault(tbl, []).append(chunk[i][2])
                i += 1
            w.add(f"g:{b12}", json.dumps(obj, separators=(",", ":"), ensure_ascii=False))
            rows_big += 1
    print(f"big bucket rows: {rows_big}")

    # ---- ASN chunks (256 per row) and ASN prefix chunks
    asn_rows = 0
    if table_exists(con, "asn"):
        chunks = {}
        for r in con.execute("""SELECT asn,coalesce(org,''),coalesce(descr,''),coalesce(country,''),coalesce(rir,''),
            coalesce(abuse,''),coalesce(domain,''),coalesce(type,''),coalesce(created,''),coalesce(updated,''),
            coalesce(active,0),coalesce(abuser_score,0),coalesce(abuser_label,'') FROM asn"""):
            asn = r[0]
            chunks.setdefault(asn >> 8, {})[str(asn)] = list(r)
        for ck, obj in chunks.items():
            w.add(f"a:{ck}", json.dumps(obj, separators=(",", ":"), ensure_ascii=False))
            asn_rows += 1
    pfx_rows = 0
    if table_exists(con, "bgp_v4"):
        chunks = {}
        for asn, prefix in con.execute("SELECT asn, prefix FROM bgp_v4"):
            chunks.setdefault(asn >> 8, {}).setdefault(str(asn), []).append(prefix)
        for ck, obj in chunks.items():
            w.add(f"p:{ck}", json.dumps(obj, separators=(",", ":"), ensure_ascii=False))
            pfx_rows += 1
    w.close()
    print(f"asn rows: {asn_rows}, prefix rows: {pfx_rows}, total D1 rows written: {w.rows}, "
          f"SQL size: {out.stat().st_size/1e6:.1f} MB")

    # ---- countries.js for the Worker bundle
    cj = ROOT / "data" / "country_meta.json"
    if cj.exists():
        data = json.loads(cj.read_text())
        Path(args.countries_js).write_text("export default " + json.dumps(data, separators=(",", ":")) + ";\n")
        print(f"wrote {args.countries_js} ({len(data)} countries)")
    con.close()
    work.close()
    shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    main()
