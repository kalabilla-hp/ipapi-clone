#!/usr/bin/env python3
"""Scrape the complete IPv4 WHOIS address space.

Faithful implementation of the algorithm in the ipapi.is post
"Scraping the complete IPv4 WHOIS Address Space" (October 2023):

  1. Load all existing WHOIS records younger than 4 weeks (not stale).
  2. Extract the networks from the loaded WHOIS records into a lookup table.
  3. Find the remaining IP space not covered by the loaded networks (excluding
     reserved/bogon space). For each uncovered range:
        - take a random IP address of the current range and do a WHOIS lookup
        - if the lookup was successful, store the record and the whole network
          becomes covered (the range shrinks by the returned network)
        - if the lookup failed, add the IP to a blacklist and never use it again
  4. Repeat until no uncovered space is left (or the per-run budget is spent;
     the state is persisted so the next run continues where this one stopped).

Because ARIN and LACNIC do not publish complete bulk WHOIS databases, the
uncovered space naturally concentrates there; each lookup is an RDAP query
against the authoritative RIR server (see rdap.py).
"""
from __future__ import annotations

import argparse
import bisect
import ipaddress
import random
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    BOGON_V4_INT, db_connect, int_to_ip, ip_to_int, is_bogon_v4, log, meta_set,
    meta_get, routable_v4_ranges,
)
from rdap import rdap_lookup  # noqa: E402

STALE_SECONDS = 4 * 7 * 24 * 3600  # 4 weeks


class Coverage:
    """Union of covered IPv4 intervals (inclusive)."""

    def __init__(self):
        self.starts: list[int] = []
        self.ends: list[int] = []

    def add(self, start: int, end: int):
        if start > end:
            return
        # find overlapping/adjacent interval range
        i = bisect.bisect_left(self.ends, start - 1)
        j = bisect.bisect_right(self.starts, end + 1)
        if i < j:
            start = min(start, self.starts[i])
            end = max(end, self.ends[j - 1])
            self.starts[i:j] = [start]
            self.ends[i:j] = [end]
        else:
            self.starts.insert(i, start)
            self.ends.insert(i, end)

    def uncovered(self, space: list[tuple[int, int]]) -> list[tuple[int, int]]:
        out = []
        si = 0
        n = len(self.starts)
        for a, b in space:
            cur = a
            while si < n and self.ends[si] < cur:
                si += 1
            k = si
            while k < n and self.starts[k] <= b:
                if self.starts[k] > cur:
                    out.append((cur, self.starts[k] - 1))
                cur = max(cur, self.ends[k] + 1)
                if cur > b:
                    break
                k += 1
            if cur <= b:
                out.append((cur, b))
        return out


def build_coverage(con, stale_seconds: int = STALE_SECONDS) -> tuple[Coverage, int]:
    cov = Coverage()
    cutoff = int(time.time()) - stale_seconds
    n = 0
    for start, end in con.execute(
        "SELECT start,end FROM whois_v4 WHERE fetched_at>=? AND name!='' ORDER BY start", (cutoff,)
    ):
        cov.add(start, end)
        n += 1
    for (ip,) in con.execute("SELECT ip FROM scrape_blacklist"):
        cov.add(ip, ip)
    return cov, n


def store_record(con, rec: dict, ip_str: str, rir_hint: str = ""):
    rir = rir_hint.upper()
    if not rir:
        try:
            from rdap import rdap_url_for
            url = rdap_url_for(ip_str) or ""
            rir = {"arin": "ARIN", "ripe": "RIPE", "apnic": "APNIC", "lacnic": "LACNIC", "afrinic": "AFRINIC"}.get(
                next((k for k in ("arin", "ripe", "apnic", "lacnic", "afrinic") if k in url), ""), "RDAP")
        except Exception:  # noqa: BLE001
            rir = "RDAP"
    now = int(time.time())
    if rec.get("geofeed"):
        for u in str(rec["geofeed"]).split(","):
            u = u.strip()
            if u.startswith("http"):
                con.execute("INSERT OR IGNORE INTO geofeeds VALUES(?,?,?,?)", (u, rec["start_int"], rec["end_int"], rir))
    con.execute(
        """INSERT INTO whois_v4(start,end,rir,netname,name,domain,country,city,org_handle,
           abuse_email,abuse_name,abuse_address,abuse_phone,created,updated,raw,source,fetched_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(start,end,rir) DO UPDATE SET
             netname=excluded.netname, name=excluded.name, domain=excluded.domain,
             country=excluded.country, org_handle=excluded.org_handle,
             abuse_email=excluded.abuse_email, abuse_name=excluded.abuse_name,
             abuse_address=excluded.abuse_address, abuse_phone=excluded.abuse_phone,
             created=excluded.created, updated=excluded.updated, raw=excluded.raw,
             source=excluded.source, fetched_at=excluded.fetched_at""",
        (rec["start_int"], rec["end_int"], rir, rec.get("netname", ""), rec.get("name", ""),
         rec.get("domain", ""), (rec.get("country") or "")[:2], rec.get("city", ""), rec.get("org_handle", ""),
         rec.get("abuse_email", ""), rec.get("abuse_name", ""), rec.get("abuse_address", ""),
         rec.get("abuse_phone", ""), rec.get("created", ""), rec.get("updated", ""),
         rec.get("raw", "")[:400], "rdap", now),
    )


def run_scrape(con, budget: int = 500, workers: int = 4, time_limit: int = 0,
               rir_filter: str = "", seed: int | None = None):
    con.execute("CREATE TABLE IF NOT EXISTS scrape_blacklist(ip INTEGER PRIMARY KEY, error TEXT, ts INTEGER)")
    con.commit()
    t0 = time.time()
    cov, covered_n = build_coverage(con)
    space = routable_v4_ranges()
    log(f"coverage: {covered_n} fresh WHOIS records; computing uncovered space")
    todo = cov.uncovered(space)
    todo_total = sum(b - a + 1 for a, b in todo)
    log(f"uncovered ranges: {len(todo)} covering {todo_total:,} IPv4 addresses")
    rng = random.Random(seed)
    lock = threading.Lock()
    done = 0
    ok = 0
    fail = 0
    failed_ips: list[tuple[int, str]] = []
    # Process range by range: random IP from the current range; on success the
    # returned network is removed from the range; on failure the IP is
    # blacklisted (which shrinks the range by one address).
    queue = list(todo)

    def probe(ip_int: int):
        ip_str = int_to_ip(ip_int)
        if rir_filter:
            from rdap import rdap_url_for
            url = rdap_url_for(ip_str) or ""
            if rir_filter.lower() not in url:
                return ip_int, None, "filtered"
        rec, err = rdap_lookup(ip_str, timeout=12, retries=1)
        return ip_int, rec, err

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        while queue and done < budget and not (time_limit and time.time() - t0 > time_limit):
            a, b = queue.pop(0)
            # random IP address of the current IP range
            ip_int = rng.randint(a, b)
            fut = pool.submit(probe, ip_int)
            ip_int, rec, err = fut.result()
            done += 1
            if rec and rec.get("start") and rec.get("end"):
                s = ip_to_int(rec["start"]); e = ip_to_int(rec["end"])
                if s <= ip_int <= e:
                    rec["start_int"] = s; rec["end_int"] = e
                    store_record(con, rec, int_to_ip(ip_int))
                    cov.add(s, e)
                    ok += 1
                else:
                    failed_ips.append((ip_int, "range_mismatch"))
                    fail += 1
                con.commit()
                # recompute remaining pieces of [a,b] not covered by [s,e]
                for piece in ((a, min(b, s - 1)), (max(a, e + 1), b)):
                    if piece[0] <= piece[1]:
                        queue.insert(0, piece)
                if done % 25 == 0:
                    log(f"  {done}/{budget} lookups, ok={ok} fail={fail}, queue={len(queue)}")
            elif err == "filtered":
                # not this RIR: keep the range, just move on
                queue.append((a, b))
                if done >= budget:
                    break
                # avoid infinite loop when everything is filtered
                if len(queue) > 1 and queue[-1] == (a, b) and queue[0] == (a, b):
                    break
            else:
                # failed lookup: blacklist this IP and continue with the rest
                failed_ips.append((ip_int, err or "unknown"))
                fail += 1
                if a <= ip_int - 1:
                    queue.insert(0, (a, ip_int - 1))
                if ip_int + 1 <= b:
                    queue.insert(0, (ip_int + 1, b))
                if done % 25 == 0:
                    log(f"  {done}/{budget} lookups, ok={ok} fail={fail}, queue={len(queue)}")
    if failed_ips:
        now = int(time.time())
        con.executemany("INSERT OR IGNORE INTO scrape_blacklist(ip,error,ts) VALUES(?,?,?)",
                        [(ip, err, now) for ip, err in failed_ips])
    con.commit()
    remaining = cov.uncovered(space)
    remaining_n = sum(b - a + 1 for a, b in remaining)
    stats = {
        "lookups": done, "ok": ok, "fail": fail,
        "uncovered_before": todo_total, "uncovered_after": remaining_n,
        "seconds": round(time.time() - t0, 1),
        "coverage_pct": round(100.0 * (1 - remaining_n / sum(b - a + 1 for a, b in space)), 4),
    }
    meta_set(con, "whois_scrape_stats", stats)
    log("scrape done", stats)
    return stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default=None)
    ap.add_argument("--budget", type=int, default=500)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--time-limit", type=int, default=0)
    ap.add_argument("--rir", default="")
    ap.add_argument("--seed", type=int, default=None)
    args = ap.parse_args()
    con = db_connect(args.db)
    run_scrape(con, budget=args.budget, workers=args.workers, time_limit=args.time_limit,
               rir_filter=args.rir, seed=args.seed)
    con.close()


if __name__ == "__main__":
    main()
