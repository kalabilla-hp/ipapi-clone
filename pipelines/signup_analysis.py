#!/usr/bin/env python3
"""Signup bot-attack analysis.

Implements the counting methodology of the ipapi.is post
"Two Bot Attacks on Our Signup: 29,033 Attempts from 7,857 Outlook and
Hotmail Addresses" (October 2026):

  - one row per signup attempt: date_utc, ip, email, attack, browser, outcome
  - whether an attempt belongs to an attack is decided by its browser alone
    (browser build + configuration), never by the mailbox provider or the IP
  - per-attack summary: period, attempts, email addresses, IP addresses,
    share of attempts from an IP used with 2+ mailboxes, countries, ASNs,
    accounts created
  - "mailboxes per IP" distribution: 1, 2-4, 5-9, 10-19, 20-49, 50+
  - mailboxes tried from two or more IP addresses; attempts where the same
    mailbox came back to the same IP
  - accounts that got through (date, IP, email, attack)

Input CSV columns:
  date_utc,ip,email,attack,browser,outcome[,cpu_cores,memory_gb,screen,languages,gpu,cdp]

If no CSV is supplied, a deterministic synthetic demo dataset is generated
(marked synthetic=true in the output) so the pipeline can be exercised in CI.
"""
from __future__ import annotations

import argparse
import collections
import csv
import json
import random
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DATA, db_connect, int_to_ip, ip_to_int, log  # noqa: E402

OUT = DATA / "out"

IP_BUCKETS = [(1, 1, "1"), (2, 4, "2 - 4"), (5, 9, "5 - 9"), (10, 19, "10 - 19"),
              (20, 49, "20 - 49"), (50, 10**9, "50 +")]


def load_csv(path: str):
    rows = []
    with open(path, newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            rows.append(r)
    return rows


def analyze(rows: list[dict], con=None, synthetic: bool = False):
    attempts = len(rows)
    emails = {r["email"].lower() for r in rows}
    ips = {r["ip"] for r in rows}
    # IP -> set(mailboxes), mailbox -> set(IPs), IP -> attempts
    ip_mailboxes = collections.defaultdict(set)
    ip_attempts = collections.Counter()
    email_ips = collections.defaultdict(set)
    email_tries = collections.Counter()
    email_ip_pairs = collections.Counter()
    per_day = collections.Counter()
    per_attack = collections.defaultdict(lambda: {"attempts": 0, "emails": set(), "ips": set(), "created": 0,
                                                  "days": set(), "countries": set(), "asns": set()})
    created = []
    ip_country = {}
    ip_asn = {}

    def geo(ip):
        if ip in ip_country:
            return ip_country[ip], ip_asn[ip]
        cc, asn = "", ""
        if con is not None:
            try:
                n = ip_to_int(ip)
                row = con.execute("SELECT country FROM whois_v4 WHERE start<=? AND end>=? ORDER BY (end-start) ASC LIMIT 1", (n, n)).fetchone()
                if row and row[0]:
                    cc = row[0].upper()
                brow = con.execute("SELECT b.asn, a.org FROM bgp_v4 b LEFT JOIN asn a ON a.asn=b.asn WHERE b.start<=? AND b.end>=? ORDER BY (b.end-b.start) ASC LIMIT 1", (n, n)).fetchone()
                if brow:
                    asn = f"AS{brow[0]} {brow[1] or ''}".strip()
            except Exception:  # noqa: BLE001
                pass
        ip_country[ip] = cc
        ip_asn[ip] = asn
        return cc, asn

    for r in rows:
        ip = r["ip"]
        email = r["email"].lower()
        attack = str(r.get("attack", "1"))
        day = (r.get("date_utc") or "")[:10]
        ip_mailboxes[ip].add(email)
        ip_attempts[ip] += 1
        email_ips[email].add(ip)
        email_tries[email] += 1
        email_ip_pairs[(email, ip)] += 1
        per_day[day] += 1
        pa = per_attack[attack]
        pa["attempts"] += 1
        pa["emails"].add(email)
        pa["ips"].add(ip)
        pa["days"].add(day)
        if str(r.get("outcome", "")).lower() in ("created", "account", "success"):
            pa["created"] += 1
            created.append({"date_utc": r.get("date_utc"), "ip": ip, "email": email,
                            "attack": attack, "browser": r.get("browser", "")})
        if con is not None:
            cc, asn = geo(ip)
            if cc:
                pa["countries"].add(cc)
            if asn:
                pa["asns"].add(asn)

    multi_ip = sum(1 for ip, mbs in ip_mailboxes.items() if len(mbs) >= 2)
    attempts_multi_ip = sum(ip_attempts[ip] for ip, mbs in ip_mailboxes.items() if len(mbs) >= 2)
    buckets = []
    for lo, hi, label in IP_BUCKETS:
        n_ip = sum(1 for ip, mbs in ip_mailboxes.items() if lo <= len(mbs) <= hi)
        n_att = sum(ip_attempts[ip] for ip, mbs in ip_mailboxes.items() if lo <= len(mbs) <= hi)
        buckets.append({"mailboxes_per_ip": label, "ip_addresses": n_ip, "attempts": n_att})
    emails_multi_ip = sum(1 for e, s in email_ips.items() if len(s) >= 2)
    same_email_same_ip = sum(c for (e, ip), c in email_ip_pairs.items() if c >= 1)
    tries = sorted(email_tries.values())
    max_ip = max(ip_attempts.items(), key=lambda kv: kv[1]) if ip_attempts else ("", 0)

    # country / ASN distribution
    country_counts = collections.Counter()
    asn_counts = collections.Counter()
    if con is not None:
        for ip in ips:
            cc, asn = geo(ip)
            if cc:
                country_counts[cc] += 1
            if asn:
                asn_counts[asn] += 1

    # browser configuration clustering
    browser_cfg = collections.Counter()
    for r in rows:
        cfg = tuple(str(r.get(k, "")) for k in ("browser", "cpu_cores", "memory_gb", "screen", "languages", "cdp"))
        if any(cfg):
            browser_cfg[cfg] += 1

    out = {
        "synthetic": synthetic,
        "attempts": attempts,
        "unique_emails": len(emails),
        "unique_ips": len(ips),
        "ips_used_with_2plus_mailboxes": multi_ip,
        "attempts_from_those_ips": attempts_multi_ip,
        "share_attempts_multi_mailbox_ip": round(attempts_multi_ip / attempts, 4) if attempts else 0,
        "mailboxes_per_ip_buckets": buckets,
        "emails_used_from_2plus_ips": emails_multi_ip,
        "same_email_same_ip_pairs": same_email_same_ip,
        "median_tries_per_mailbox": statistics.median(tries) if tries else 0,
        "max_tries_per_mailbox": max(tries) if tries else 0,
        "accounts_created": len(created),
        "created_share": round(len(created) / attempts, 5) if attempts else 0,
        "max_attempts_single_ip": {"ip": max_ip[0], "attempts": max_ip[1]},
        "attempts_per_day": dict(sorted(per_day.items())),
        "max_attempts_per_day": max(per_day.values()) if per_day else 0,
        "attacks": {k: {"attempts": v["attempts"], "emails": len(v["emails"]), "ips": len(v["ips"]),
                        "countries": len(v["countries"]), "asns": len(v["asns"]),
                        "accounts_created": v["created"], "days": len(v["days"])}
                    for k, v in sorted(per_attack.items())},
        "top_countries": country_counts.most_common(20),
        "top_asns": asn_counts.most_common(20),
        "browser_configs": [{"config": list(k), "attempts": v} for k, v in browser_cfg.most_common(10)],
        "created_accounts": created[:200],
    }
    return out


def generate_demo_csv(path: Path, n_attempts: int = 4000, seed: int = 20261028):
    """Deterministic synthetic dataset with the attack's statistical shape."""
    rng = random.Random(seed)
    tlds = ["outlook.com", "hotmail.com"]
    first = ["john", "mary", "michael", "jennifer", "david", "sarah", "james", "emma", "robert", "linda"]
    last = ["smith", "johnson", "williams", "brown", "jones", "garcia", "miller", "davis", "wilson", "moore"]
    gpus = [f"NVIDIA GeForce RTX {m}" for m in ("3060", "3070", "3080", "3090", "4060", "4070", "4080", "4090")]
    # 40 residential proxy IPs heavily reused + 400 single-use IPs
    heavy_ips = [f"{rng.choice([68, 69, 73, 96, 98, 174])}.{rng.randint(1, 254)}.{rng.randint(1, 254)}.{rng.randint(1, 254)}"
                 for _ in range(40)]
    light_ips = [f"{rng.choice([71, 76, 99, 136, 173])}.{rng.randint(1, 254)}.{rng.randint(1, 254)}.{rng.randint(1, 254)}"
                 for _ in range(800)]
    mailboxes = [f"{rng.choice(first)}.{rng.choice(last)}{rng.randint(1, 99999)}@{rng.choice(tlds)}" for _ in range(1200)]
    start = datetime(2026, 10, 16, 17, 57, tzinfo=timezone.utc)
    rows = []
    created = 0
    for i in range(n_attempts):
        ts = start + timedelta(seconds=int(i * (8 * 86400 / n_attempts)))
        ip = rng.choice(heavy_ips) if rng.random() < 0.6 else rng.choice(light_ips)
        email = rng.choice(mailboxes[:400]) if rng.random() < 0.5 else rng.choice(mailboxes)
        outcome = "refused"
        if created < 12 and i % 300 == 0:
            outcome = "created"
            created += 1
        rows.append({
            "date_utc": ts.strftime("%Y-%m-%d %H:%M:%S"), "ip": ip, "email": email, "attack": "2",
            "browser": "Chrome 146 / Windows 10 / CDP" if i < n_attempts * 0.95 else "Camoufox",
            "outcome": outcome, "cpu_cores": "8", "memory_gb": "8", "screen": "1920x1080",
            "languages": "en-US", "gpu": rng.choice(gpus), "cdp": "1",
        })
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    return path


def write_report(stats: dict, path: Path):
    lines = [
        "<!doctype html><html><head><meta charset=utf-8><title>Signup bot attack analysis</title>",
        "<style>body{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem}",
        "table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px;text-align:left}</style></head><body>",
        "<h1>Signup bot attack analysis</h1>",
    ]
    if stats.get("synthetic"):
        lines.append("<p><strong>Note:</strong> synthetic demonstration dataset (the pipeline's real input is the signup server log CSV).</p>")
    lines.append(f"<p>Attempts: {stats['attempts']} · Mailboxes: {stats['unique_emails']} · IPs: {stats['unique_ips']} · "
                 f"Accounts created: {stats['accounts_created']}</p>")
    lines.append("<h2>Mailboxes per IP address</h2><table><tr><th>Mailboxes per IP</th><th>IP addresses</th><th>Attempts</th></tr>")
    for b in stats["mailboxes_per_ip_buckets"]:
        lines.append(f"<tr><td>{b['mailboxes_per_ip']}</td><td>{b['ip_addresses']}</td><td>{b['attempts']}</td></tr>")
    lines.append("</table><h2>Attempts per day</h2><table><tr><th>Day</th><th>Attempts</th></tr>")
    for d, n in stats["attempts_per_day"].items():
        lines.append(f"<tr><td>{d}</td><td>{n}</td></tr>")
    lines.append("</table><h2>Attacks</h2><table><tr><th>Attack</th><th>Attempts</th><th>Mailboxes</th><th>IPs</th><th>Accounts</th></tr>")
    for k, v in stats["attacks"].items():
        lines.append(f"<tr><td>{k}</td><td>{v['attempts']}</td><td>{v['emails']}</td><td>{v['ips']}</td><td>{v['accounts_created']}</td></tr>")
    lines.append("</table></body></html>")
    path.write_text("\n".join(lines))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default="")
    ap.add_argument("--db", default=None)
    ap.add_argument("--out-dir", default=str(OUT))
    ap.add_argument("--demo-attempts", type=int, default=4000)
    args = ap.parse_args()
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    synthetic = False
    if args.csv:
        rows = load_csv(args.csv)
    else:
        demo = out_dir / "signup_attempts_synthetic.csv"
        generate_demo_csv(demo, args.demo_attempts)
        rows = load_csv(str(demo))
        synthetic = True
    con = db_connect(args.db) if args.db else None
    stats = analyze(rows, con, synthetic)
    (out_dir / "signup_attack_analysis.json").write_text(json.dumps(stats, indent=2))
    write_report(stats, out_dir / "signup_attack_report.html")
    log(f"signup analysis: attempts={stats['attempts']} emails={stats['unique_emails']} ips={stats['unique_ips']} "
        f"created={stats['accounts_created']} synthetic={synthetic}")


if __name__ == "__main__":
    main()
