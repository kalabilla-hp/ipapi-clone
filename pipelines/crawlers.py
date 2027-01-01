#!/usr/bin/env python3
"""Ingest published crawler IP ranges (is_crawler).

Google documents exactly one way to verify its crawlers: the IP's PTR must end
in googlebot.com (or search.msn.com for Bing) and the hostname must
forward-resolve back to the same IP. The official JSON range files are
ingested here as an independent, forward-confirmable source; the API server
additionally checks crawler PTR suffixes on the crawled hostnames.
"""
from __future__ import annotations

import ipaddress
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import db_connect, http_json, log, meta_set  # noqa: E402

SOURCES = [
    ("GoogleBot", "https://developers.google.com/static/search/apis/ipranges/googlebot.json"),
    ("GoogleSpecialCrawler", "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json"),
    ("GoogleUserTriggeredFetcher", "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json"),
    ("BingBot", "https://www.bing.com/toolbox/bingbot.json"),
    ("GPTBot", "https://openai.com/gptbot.json"),
    ("OAI-SearchBot", "https://openai.com/searchbot.json"),
    ("ChatGPT-User", "https://openai.com/chatgpt-user.json"),
]


def main():
    con = db_connect()
    con.execute("CREATE TABLE IF NOT EXISTS crawlers(start INTEGER, end INTEGER, name TEXT, source TEXT, PRIMARY KEY(start,end,name))")
    total = 0
    for name, url in SOURCES:
        try:
            d = http_json(url, cache=False)
        except Exception as exc:  # noqa: BLE001
            log(f"crawler source {name} failed: {exc}")
            continue
        rows = []
        for p in d.get("prefixes", []):
            v4 = p.get("ipv4Prefix")
            if not v4:
                continue
            net = ipaddress.ip_network(v4, strict=False)
            label = name
            if name == "GoogleSpecialCrawler" and p.get("service"):
                label = f"GoogleBot ({p['service']})"
            rows.append((int(net.network_address), int(net.broadcast_address), label, url))
        con.executemany("INSERT OR REPLACE INTO crawlers VALUES(?,?,?,?)", rows)
        con.commit()
        total += len(rows)
        log(f"crawlers {name}: {len(rows)} IPv4 prefixes")
    meta_set(con, "crawler_ranges", total)
    log(f"crawlers total: {total}")
    con.close()


if __name__ == "__main__":
    main()
