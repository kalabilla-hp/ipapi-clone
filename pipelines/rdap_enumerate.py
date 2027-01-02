#!/usr/bin/env python3
"""Enumerate every IPv4 network of the RIRs without a bulk WHOIS database.

ARIN publishes no WHOIS database at all; LACNIC's bulk dump has no owner
names; AFRINIC's dump is sometimes unreachable. This script takes the complete
list of delegated IPv4 networks from the RIR delegated-stats files and queries
each network's RDAP record one by one (sharded across matrix jobs), recording
organisation, domain, abuse contact and RFC 8805 geofeed URLs.

For networks of at least 256 addresses it additionally probes a few random IPs
inside the network: ARIN RDAP returns the *most specific* network for an IP, so
these probes discover ARIN customer delegations (CustName records) that the
delegated-stats file does not list.

Usage:
  python3 pipelines/rdap_enumerate.py --shard 0 --shards 20 --out rdap_0.jsonl.gz
  python3 pipelines/rdap_enumerate.py --merge rdap_*.jsonl.gz --out data/rdap_whois.jsonl.gz
"""
from __future__ import annotations

import argparse
import gzip
import json
import random
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DATA, iter_gz_url, log, meta_set, int_to_ip, ip_to_int, db_connect  # noqa: E402
from rdap import rdap_lookup  # noqa: E402

# AFRINIC's own FTP host is unreachable from GitHub-hosted runners, so the
# delegated stats are fetched from the APNIC/RIPE mirrors of the NRO files.
DELEGATED = {
    "ARIN": ["https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest"],
    "AFRINIC": [
        "https://ftp.apnic.net/stats/afrinic/delegated-afrinic-extended-latest",
        "https://ftp.ripe.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
        "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest",
    ],
}
# LACNIC's delegated stats file only lists top-level allocations; its bulk CSV
# lists all ~492k inetnum objects (allocations, reallocations and assignments).
LACNIC_CSV = "https://ftp.lacnic.net/lacnic/dbase/lacnic.db.csv.gz"


def load_targets(rirs):
    targets = []
    for rir in rirs:
        if rir == "LACNIC":
            log(f"loading LACNIC inetnum inventory: {LACNIC_CSV}")
            for line in iter_gz_url(LACNIC_CSV):
                if not line or line.startswith("#") or "|" not in line:
                    continue
                p = line.split("|")
                if len(p) < 6 or p[2] != "ipv4" or p[3] in ("*", ""):
                    continue
                try:
                    start = ip_to_int(p[3]); count = int(p[4])
                except Exception:  # noqa: BLE001
                    continue
                if count <= 0:
                    continue
                targets.append((rir, start, start + count - 1, count, p[6] if len(p) > 6 else ""))
            continue
        urls = DELEGATED[rir] if isinstance(DELEGATED.get(rir), list) else [DELEGATED[rir]]
        loaded = False
        for url in urls:
            log(f"loading delegated stats for {rir}: {url}")
            try:
                for line in iter_gz_url(url):
                    if not line or line.startswith("#") or "|" not in line:
                        continue
                    p = line.split("|")
                    if len(p) < 7 or p[0].upper() != rir:
                        continue
                    if p[2] != "ipv4" or p[3] in ("*", ""):
                        continue
                    try:
                        start = ip_to_int(p[3]); count = int(p[4])
                    except Exception:  # noqa: BLE001
                        continue
                    if count <= 0:
                        continue
                    targets.append((rir, start, start + count - 1, count, p[6] if len(p) > 6 else ""))
                loaded = True
                break
            except Exception as exc:  # noqa: BLE001
                log(f"  {rir} source failed ({url}): {exc}")
        if not loaded:
            log(f"WARNING: could not load delegated stats for {rir}; continuing without it")
    targets.sort(key=lambda t: (t[1], t[0]))
    return targets


def record_from_rdap(rec, rir):
    return {
        "start": rec.get("start", ""), "end": rec.get("end", ""), "rir": rir,
        "netname": rec.get("netname", ""), "name": rec.get("name", ""),
        "domain": rec.get("domain", ""), "country": rec.get("country", ""),
        "city": rec.get("city", ""), "org_handle": rec.get("org_handle", ""),
        "abuse_email": rec.get("abuse_email", ""), "abuse_name": rec.get("abuse_name", ""),
        "abuse_address": rec.get("abuse_address", ""), "abuse_phone": rec.get("abuse_phone", ""),
        "created": rec.get("created", ""), "updated": rec.get("updated", ""),
        "raw": rec.get("raw", "")[:400], "geofeed": rec.get("geofeed", ""),
    }


def probe_network(args):
    rir, start, end, count, status = args
    out = []
    try:
        rec, err = rdap_lookup(int_to_ip(start), timeout=8, retries=1)
    except Exception:  # noqa: BLE001
        rec = None
    if rec and rec.get("start") and rec.get("end"):
        out.append(record_from_rdap(rec, rir))
    # extra random IP probes inside larger networks discover ARIN/AFRINIC
    # customer delegations / sub-allocations (RDAP returns the most specific
    # network for an IP)
    if rir in ("ARIN", "AFRINIC") and count >= 256:
        rng = random.Random(start)
        for _ in range(3):
            ip = rng.randint(start, end)
            if ip == start:
                continue
            try:
                r2, _ = rdap_lookup(int_to_ip(ip), timeout=8, retries=1)
            except Exception:  # noqa: BLE001
                r2 = None
            if r2 and r2.get("start") and r2.get("end"):
                if rec is None or r2.get("start") != rec.get("start"):
                    out.append(record_from_rdap(r2, rir))
    return out


def run(shard, shards, out_path, rirs, workers, time_limit):
    targets = load_targets(rirs)
    log(f"total delegated IPv4 networks: {len(targets)}")
    mine = [t for i, t in enumerate(targets) if i % shards == shard]
    log(f"shard {shard}/{shards}: {len(mine)} networks, workers={workers}")
    t0 = time.time()
    seen = set()
    n = 0
    with gzip.open(out_path, "wt", encoding="utf-8") as f, ThreadPoolExecutor(max_workers=workers) as pool:
        for records in pool.map(probe_network, mine):
            for r in records:
                key = (r["start"], r["end"], r["rir"])
                if key in seen:
                    continue
                seen.add(key)
                f.write(json.dumps(r) + "\n")
                n += 1
            if len(mine) and (n % 200 == 0):
                f.flush()
            if time_limit and time.time() - t0 > time_limit:
                log(f"shard {shard}: time limit reached")
                break
    stats = {"shard": shard, "shards": shards, "targets": len(mine), "records": n,
             "seconds": round(time.time() - t0, 1)}
    log(f"shard {shard} done: {stats}")
    return stats


def merge(paths, out_path):
    seen = {}
    for p in paths:
        with gzip.open(p, "rt", encoding="utf-8") as f:
            for line in f:
                try:
                    r = json.loads(line)
                except Exception:  # noqa: BLE001
                    continue
                key = (r.get("start"), r.get("end"), r.get("rir"))
                old = seen.get(key)
                if old is None or (not old.get("name") and r.get("name")):
                    seen[key] = r
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    with gzip.open(out_path, "wt", encoding="utf-8", compresslevel=9) as f:
        for r in seen.values():
            f.write(json.dumps(r) + "\n")
    log(f"merged {len(paths)} files -> {out_path}: {len(seen)} unique records, "
        f"{Path(out_path).stat().st_size/1e6:.1f} MB gz")
    return len(seen)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shard", type=int, default=0)
    ap.add_argument("--shards", type=int, default=1)
    ap.add_argument("--out", default="rdap_enumerate.jsonl.gz")
    ap.add_argument("--rirs", default="ARIN,LACNIC,AFRINIC")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--time-limit", type=int, default=0)
    ap.add_argument("--merge", nargs="*", default=None)
    args = ap.parse_args()
    if args.merge is not None:
        merge(args.merge, args.out)
        return
    stats = run(args.shard, args.shards, args.out, args.rirs.split(","), args.workers, args.time_limit)
    print(json.dumps(stats))


if __name__ == "__main__":
    main()
