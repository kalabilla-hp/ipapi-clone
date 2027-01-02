#!/usr/bin/env python3
"""Hosting provider detection algorithm.

Implements all six steps of the ipapi.is post
"An Algorithm to Detect Hosting Providers and their IP Ranges" (Sept 2023):

  1. Download a list of the top 1 million domain names (Cloudflare Radar,
     falling back to the Tranco top-1M list when Radar's public CSV refuses).
  2. Lookup the IPv4 address for every domain name.
  3. Clean the obtained IP addresses: drop addresses our database already
     classifies as hosting; deduplicate -> candidate IP list.
  4. Obtain WHOIS records (RDAP) for every candidate IP address.
  5. Parse the WHOIS record and extract the organisation name and domains;
     filter bad domains, order by frequency, compute name/domain similarity
     and build candidate organisation URLs.
  6. Crawl the website and classify the website text. Confident hosting
     classifications promote the organisation's WHOIS networks into the
     hosting_ranges table; indecisive scores go to a human review list.
"""
from __future__ import annotations

import argparse
import io
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.request
import zipfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (  # noqa: E402
    BAD_DOMAINS, DATA, UA, WORK, classify_org_type, db_connect, domain_similarity,
    email_domains, http_get, int_to_ip, ip_to_int, is_bad_domain, log, meta_set,
    norm_name, pick_org_domain, range_to_cidrs,
)
from ipdb import insert_hosting_range, lookup_asn, lookup_bgp_v4, lookup_cloud_v4, lookup_whois_v4  # noqa: E402
from rdap import rdap_lookup  # noqa: E402
from textclass import classify_text, crawl_html, extract_text  # noqa: E402

TOP1M = WORK / "top1m.txt"
RESOLVED = WORK / "resolved.jsonl"
CANDIDATES = WORK / "candidates.json"
CAND_WHOIS = WORK / "candidate_whois.jsonl"
URL_CANDS = WORK / "url_candidates.jsonl"
CRAWL_RESULTS = WORK / "crawl_results.jsonl"
OUT_DIR = DATA / "out"
OUT_TSV = OUT_DIR / "classifiedHostingProviders.tsv"
REVIEW_TSV = OUT_DIR / "hosting_review.tsv"

RADAR_URLS = [
    "https://radar.cloudflare.com/domains?format=csv",
    "https://radar.cloudflare.com/ranking/top-domains.csv",
]
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"


# ---------------------------------------------------------------- step 1
TOP1M_SRC = WORK / "top1m.source"
SOURCE_TAG = "tranco+umbrella+majestic+v2"
UMBRELLA_URL = "http://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"
MAJESTIC_URL = "https://downloads.majestic.com/majestic_million.csv"


def _read_rank_csv_zip(url: str, col_domain: int = 1, limit: int = 1_000_000):
    import zipfile
    raw = http_get(url, timeout=300, cache=False)
    zf = zipfile.ZipFile(io.BytesIO(raw))
    name = zf.namelist()[0]
    out = []
    with zf.open(name) as fh:
        for line in io.TextIOWrapper(fh, encoding="utf-8", errors="replace"):
            parts = line.strip().split(",")
            if len(parts) > col_domain and "." in parts[col_domain]:
                out.append(parts[col_domain].lower())
                if len(out) >= limit:
                    break
    return out


def _read_majestic(limit: int = 1_000_000):
    raw = http_get(MAJESTIC_URL, timeout=300, cache=False).decode("utf-8", "replace")
    out = []
    for line in raw.splitlines()[1:]:
        parts = line.split(",")
        if len(parts) > 2 and "." in parts[2]:
            out.append(parts[2].lower())
            if len(out) >= limit:
                break
    return out


def step1_domains(limit: int = 0):
    """Download the top-1M domain ranking.

    Cloudflare Radar's public CSV is behind a bot challenge and its API needs a
    token, so unless RADAR_TOP_DOMAINS_URL is configured we merge the three
    major public top-1M rankings: Tranco, Cisco Umbrella and Majestic Million.
    A domain's merged rank is the mean of the normalised ranks it appears in.
    """
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    target = limit or 1_000_000
    cached_src = TOP1M_SRC.read_text().strip() if TOP1M_SRC.exists() else ""
    have_cf = bool(os.environ.get("CLOUDFLARE_API_TOKEN", "").strip())
    cache_ok = (cached_src.endswith("+v2") and (not have_cf or "cloudflare-radar" in cached_src))
    if TOP1M.exists() and cache_ok:
        n = sum(1 for _ in open(TOP1M))
        if n >= target:
            log(f"step1: using cached {TOP1M} ({n} domains, {cached_src})")
            return n
    sources = {}
    source_desc = []
    # Cloudflare Radar API: requires an API token with the "Radar Read"
    # permission (CLOUDFLARE_API_TOKEN). The RANKING_BUCKET dataset gives the
    # top 20,000 domains; they are placed ahead of the merged public rankings.
    cf_token = os.environ.get("CLOUDFLARE_API_TOKEN", "").strip()
    radar_domains = []
    if cf_token:
        try:
            req = urllib.request.Request(
                "https://api.cloudflare.com/client/v4/radar/datasets?datasetType=RANKING_BUCKET",
                headers={"Authorization": f"Bearer {cf_token}", "User-Agent": UA})
            with urllib.request.urlopen(req, timeout=30) as r:
                d = json.loads(r.read())
            datasets = ((d.get("result") or {}).get("datasets") or [])
            # pick the largest ranking dataset by the count in its title
            def _ds_size(x):
                m = re.search(r"(\d[\d,]*)", x.get("title", "") or x.get("description", ""))
                return int(m.group(1).replace(",", "")) if m else 0
            datasets.sort(key=_ds_size, reverse=True)
            if datasets:
                ds = datasets[0]
                req2 = urllib.request.Request(
                    f"https://api.cloudflare.com/client/v4/radar/datasets/{ds['id']}?format=CSV",
                    headers={"Authorization": f"Bearer {cf_token}", "User-Agent": UA, "Accept": "text/csv"})
                with urllib.request.urlopen(req2, timeout=300) as r2:
                    csv_text = r2.read().decode("utf-8", "replace")
                rows = []
                for idx, line in enumerate(csv_text.splitlines()):
                    parts = [c.strip().strip('"') for c in line.replace("\t", ",").split(",")]
                    dom = ""
                    for c in parts:
                        cl = c.lower()
                        if "." in cl and " " not in cl and not cl.replace(".", "").isdigit():
                            dom = cl
                            break
                    if not dom:
                        continue
                    rank = None
                    if parts and parts[0].isdigit():
                        rank = int(parts[0])
                    rows.append((rank if rank is not None else idx, dom))
                rows.sort(key=lambda x: x[0])
                radar_domains = [d for _, d in rows]
                if radar_domains:
                    log(f"step1: Cloudflare Radar dataset '{ds.get('title')}' -> {len(radar_domains)} domains")
        except Exception as exc:  # noqa: BLE001
            log(f"step1: Cloudflare Radar API failed: {exc}")
    radar_url = os.environ.get("RADAR_TOP_DOMAINS_URL", "").strip()
    if radar_url:
        try:
            raw = http_get(radar_url, timeout=180, cache=False)
            txt = raw.decode("utf-8", "replace")
            if not txt.lstrip().startswith("<"):
                doms = []
                for line in txt.splitlines():
                    parts = [p.strip() for p in line.split(",")]
                    if not parts:
                        continue
                    cand = parts[-1] if len(parts) > 1 and parts[0].isdigit() else parts[0]
                    if "." in cand and " " not in cand:
                        doms.append(cand.lower())
                if doms:
                    sources["radar"] = doms
                    source_desc.append("cloudflare-radar")
        except Exception as exc:  # noqa: BLE001
            log(f"step1: RADAR_TOP_DOMAINS_URL failed: {exc}")
    if not sources:
        for name, fn in (("tranco", lambda: _read_rank_csv_zip(TRANCO_URL)),
                         ("umbrella", lambda: _read_rank_csv_zip(UMBRELLA_URL)),
                         ("majestic", _read_majestic)):
            try:
                doms = fn()
                if doms:
                    sources[name] = doms
                    source_desc.append(name)
                    log(f"step1: {name} list: {len(doms)} domains")
            except Exception as exc:  # noqa: BLE001
                log(f"step1: source {name} failed: {exc}")
    if not sources:
        raise RuntimeError("no top-domain source available")
    # merge by mean normalised rank
    score = {}
    for name, doms in sources.items():
        m = max(1, len(doms))
        for i, d in enumerate(doms):
            r = i / m
            if d in score:
                s0, c0 = score[d]
                score[d] = (s0 + r, c0 + 1)
            else:
                score[d] = (r, 1)
    ranked = sorted(score.items(), key=lambda kv: (kv[1][0] / kv[1][1], kv[0]))
    uniq = []
    seen = set()
    if radar_domains:
        source_desc.insert(0, "cloudflare-radar")
    for d in radar_domains:
        if d not in seen:
            seen.add(d)
            uniq.append(d)
            if len(uniq) >= min(target, 1_000_000):
                break
    for d, _ in ranked:
        if len(uniq) >= min(target, 1_000_000):
            break
        if d not in seen:
            seen.add(d)
            uniq.append(d)
    TOP1M.write_text("\n".join(uniq) + "\n")
    src_tag = "+".join(source_desc) + "+v2"
    TOP1M_SRC.write_text(src_tag)
    meta_set(db_connect(), "hosting_top1m_source", src_tag)
    log(f"step1: wrote {len(uniq)} merged domains from {src_tag}")
    return len(uniq)


# ---------------------------------------------------------------- step 2
def _resolve(domain: str):
    try:
        return domain, socket.gethostbyname(domain), None
    except socket.gaierror as exc:
        return domain, None, str(exc)


def step2_resolve(limit: int = 0, workers: int = 64, time_limit: int = 0):
    if not TOP1M.exists():
        step1_domains(0)
    domains = [d.strip() for d in TOP1M.read_text().splitlines() if d.strip()]
    if limit:
        domains = domains[:limit]
    done = set()
    if RESOLVED.exists():
        for line in open(RESOLVED):
            try:
                done.add(json.loads(line)["domain"])
            except Exception:  # noqa: BLE001
                pass
    todo = [d for d in domains if d not in done]
    log(f"step2: resolving {len(todo)} domains ({len(done)} already done), workers={workers}")
    t0 = time.time()
    n = 0
    with open(RESOLVED, "a") as out, ThreadPoolExecutor(max_workers=workers) as pool:
        for domain, ip, err in pool.map(_resolve, todo):
            out.write(json.dumps({"domain": domain, "ip": ip, "error": err}) + "\n")
            n += 1
            if n % 5000 == 0:
                out.flush()
                log(f"  resolved {n}/{len(todo)} ({time.time()-t0:.0f}s)")
            if time_limit and time.time() - t0 > time_limit:
                log(f"step2: time limit reached after {n} lookups")
                break
    out_n = sum(1 for _ in open(RESOLVED))
    log(f"step2: done, {out_n} total resolved entries")
    return out_n


# ---------------------------------------------------------------- step 3
def is_known_hosting(con, ip: int) -> bool:
    if lookup_cloud_v4(con, ip):
        return True
    row = con.execute("SELECT 1 FROM hosting_ranges WHERE start<=? AND end>=? LIMIT 1", (ip, ip)).fetchone()
    if row:
        return True
    w = lookup_whois_v4(con, ip)
    if w and w.get("type") == "hosting":
        return True
    bgp = lookup_bgp_v4(con, ip)
    if bgp:
        asn = lookup_asn(con, bgp["asn"])
        if asn and asn.get("type") == "hosting":
            return True
    return False


def step3_clean():
    """Remove IPs already classified as hosting, dedupe -> candidate IP list."""
    con = db_connect()
    seen = set()
    resolved = 0
    hosts_removed = 0
    cands = []
    for line in open(RESOLVED):
        try:
            r = json.loads(line)
        except Exception:  # noqa: BLE001
            continue
        ip = r.get("ip")
        if not ip:
            continue
        try:
            n = ip_to_int(ip)
        except Exception:  # noqa: BLE001
            continue
        resolved += 1
        if n in seen:
            continue
        seen.add(n)
        if is_known_hosting(con, n):
            hosts_removed += 1
            continue
        cands.append({"ip": ip, "ip_int": n, "domain": r.get("domain")})
    CANDIDATES.write_text(json.dumps(cands))
    stats = {"resolved": resolved, "unique_ips": len(seen),
             "already_hosting": hosts_removed, "candidates": len(cands)}
    meta_set(con, "hosting_step3_stats", stats)
    log("step3:", stats)
    return stats


# ---------------------------------------------------------------- step 4
def _whois_candidate(ip_str: str):
    rec, err = rdap_lookup(ip_str)
    return ip_str, rec, err


def store_rdap(con, ip_str: str, rec: dict):
    now = int(time.time())
    rir = "ARIN"
    try:
        from rdap import rdap_url_for
        url = rdap_url_for(ip_str) or ""
        for k, v in (("arin", "ARIN"), ("ripe", "RIPE"), ("apnic", "APNIC"), ("lacnic", "LACNIC"), ("afrinic", "AFRINIC")):
            if k in url:
                rir = v
    except Exception:  # noqa: BLE001
        pass
    s, e = ip_to_int(rec["start"]), ip_to_int(rec["end"])
    if rec.get("geofeed"):
        for u in str(rec["geofeed"]).split(","):
            u = u.strip()
            if u.startswith("http"):
                con.execute("INSERT OR IGNORE INTO geofeeds VALUES(?,?,?,?)", (u, s, e, rir))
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
        (s, e, rir, rec.get("netname", ""), rec.get("name", ""), rec.get("domain", ""),
         (rec.get("country") or "")[:2], rec.get("city", ""), rec.get("org_handle", ""), rec.get("abuse_email", ""),
         rec.get("abuse_name", ""), rec.get("abuse_address", ""), rec.get("abuse_phone", ""),
         rec.get("created", ""), rec.get("updated", ""), rec.get("raw", "")[:400], "rdap", now))
    return s, e


def step4_whois(limit: int = 0, workers: int = 4, time_limit: int = 0):
    con = db_connect()
    if not CANDIDATES.exists():
        step3_clean()
    cands = json.loads(CANDIDATES.read_text())
    done = set()
    if CAND_WHOIS.exists():
        for line in open(CAND_WHOIS):
            try:
                done.add(json.loads(line)["ip"])
            except Exception:  # noqa: BLE001
                pass
    todo = [c for c in cands if c["ip"] not in done]
    if limit:
        todo = todo[:limit]
    log(f"step4: WHOIS/RDAP for {len(todo)} candidate IPs ({len(done)} done), workers={workers}")
    t0 = time.time()
    n = ok = 0
    with open(CAND_WHOIS, "a") as out, ThreadPoolExecutor(max_workers=workers) as pool:
        for ip_str, rec, err in pool.map(_whois_candidate, [c["ip"] for c in todo]):
            entry = {"ip": ip_str, "error": err}
            if rec and rec.get("start") and rec.get("end"):
                try:
                    s, e = store_rdap(con, ip_str, rec)
                    entry.update({
                        "start": rec["start"], "end": rec["end"], "netname": rec.get("netname", ""),
                        "org_name": rec.get("name", ""), "country": rec.get("country", ""),
                        "domain": rec.get("domain", ""), "abuse_email": rec.get("abuse_email", ""),
                        "raw": rec.get("raw", ""),
                    })
                    ok += 1
                except Exception as exc:  # noqa: BLE001
                    entry["error"] = f"store:{exc}"
            out.write(json.dumps(entry) + "\n")
            n += 1
            if n % 50 == 0:
                out.flush(); con.commit()
                log(f"  whois {n}/{len(todo)} ok={ok} ({time.time()-t0:.0f}s)")
            if time_limit and time.time() - t0 > time_limit:
                log(f"step4: time limit reached after {n}")
                break
    con.commit()
    log(f"step4: done n={n} ok={ok}")
    return {"lookups": n, "ok": ok}


# ---------------------------------------------------------------- step 5
def filter_bad_domains(domains):
    out = []
    for d in domains:
        d = d.lower().strip(".")
        if is_bad_domain(d):
            continue
        if d in BAD_DOMAINS:
            continue
        if any(x in d for x in ("noreply", "no-reply", "abuse@", "hostmaster", "postmaster")):
            continue
        out.append(d)
    return out


def sort_by_domain_frequency(domains):
    c = Counter(domains)
    return [d for d, _ in sorted(c.items(), key=lambda kv: (-kv[1], len(kv[0])))]


def build_url_candidates(org_name: str, raw: str, explicit_domain: str = "", abuse_email: str = ""):
    """Step 5: extract domains, filter, order by frequency, check similarity."""
    domains = []
    if explicit_domain:
        domains.append(explicit_domain.lower())
    if abuse_email:
        domains.extend(email_domains(abuse_email))
    domains.extend(email_domains(raw))
    # URLs mentioned in remarks/descr
    for m in re.finditer(r"(?:https?://|www\.)([a-z0-9.\-]+\.[a-z]{2,})", raw or "", re.I):
        domains.append(m.group(1).lower())
    filtered = filter_bad_domains(domains)
    ranked = sort_by_domain_frequency(filtered)
    urls = []
    for d in ranked:
        sim = domain_similarity(d, org_name)
        if sim >= 0.45:
            urls.append({"domain": d, "url": f"https://{d}", "similarity": sim})
            urls.append({"domain": d, "url": f"https://www.{d}", "similarity": sim})
        if len(urls) >= 4:
            break
    return urls, ranked


def step5_url_candidates():
    """Group candidate WHOIS records by organisation and build URL candidates."""
    if not CAND_WHOIS.exists():
        log("step5: no candidate_whois.jsonl yet")
        return 0
    by_org: dict[str, dict] = {}
    for line in open(CAND_WHOIS):
        try:
            r = json.loads(line)
        except Exception:  # noqa: BLE001
            continue
        if not r.get("org_name"):
            continue
        key = norm_name(r["org_name"])
        ent = by_org.setdefault(key, {"org_name": r["org_name"], "country": r.get("country", ""),
                                      "raw": r.get("raw", ""), "domain": r.get("domain", ""),
                                      "abuse_email": r.get("abuse_email", ""), "ips": [], "ranges": set()})
        ent["ips"].append(r["ip"])
        try:
            ent["ranges"].add((ip_to_int(r["start"]), ip_to_int(r["end"])))
        except Exception:  # noqa: BLE001
            pass
        if r.get("raw") and len(r["raw"]) > len(ent["raw"]):
            ent["raw"] = r["raw"]
        if not ent["domain"] and r.get("domain"):
            ent["domain"] = r["domain"]
    con = db_connect()
    cached = {row[0]: (row[1], row[2]) for row in con.execute("SELECT name_norm,type,domain FROM org_types")}
    n = 0
    with open(URL_CANDS, "w") as out:
        for key, ent in by_org.items():
            if key in cached:
                continue  # already classified earlier
            urls, ranked = build_url_candidates(ent["org_name"], ent["raw"], ent["domain"], ent["abuse_email"])
            # Also consider the org's WHOIS records in our DB (bulk dumps) for more emails.
            row = con.execute(
                "SELECT raw, abuse_email, domain FROM whois_v4 WHERE lower(name)=lower(?) LIMIT 3",
                (ent["org_name"],)).fetchall()
            for raw, abuse, dom in row:
                u2, _ = build_url_candidates(ent["org_name"], raw or "", dom or "", abuse or "")
                for u in u2:
                    if u not in urls:
                        urls.append(u)
            ent_out = dict(ent)
            ent_out["ranges"] = sorted(ent_out["ranges"])
            ent_out["url_candidates"] = urls[:4]
            ent_out["domains_ranked"] = ranked[:5]
            out.write(json.dumps(ent_out) + "\n")
            n += 1
    log(f"step5: {n} organisations with URL candidates")
    return n


# ---------------------------------------------------------------- step 6
def step6_crawl_classify(limit: int = 0, workers: int = 8, time_limit: int = 0):
    if not URL_CANDS.exists():
        log("step6: no url_candidates.jsonl")
        return {}
    con = db_connect()
    entries = [json.loads(line) for line in open(URL_CANDS) if line.strip()]
    done_keys = set()
    if CRAWL_RESULTS.exists():
        for line in open(CRAWL_RESULTS):
            try:
                done_keys.add(json.loads(line)["org_norm"])
            except Exception:  # noqa: BLE001
                pass
    todo = [e for e in entries if norm_name(e["org_name"]) not in done_keys]
    if limit:
        todo = todo[:limit]
    log(f"step6: crawling/classifying {len(todo)} organisations, workers={workers}")
    t0 = time.time()

    def work(ent):
        urls = [u["url"] for u in ent.get("url_candidates", [])]
        for url in urls:
            html, err = crawl_html(url)
            if not html:
                continue
            text = extract_text(html)
            res = classify_text(text)
            return ent, url, res, len(text)
        return ent, None, {"is_hosting": False, "score": 0.0, "hits": [], "review": True,
                           "error": "no_crawl_success"}, 0

    stats = {"orgs": 0, "hosting": 0, "review": 0, "not_hosting": 0, "failed": 0, "promoted_ranges": 0}
    now = int(time.time())
    with open(CRAWL_RESULTS, "a") as out, open(OUT_TSV, "a") as tsv, open(REVIEW_TSV, "a") as review, \
            ThreadPoolExecutor(max_workers=workers) as pool:
        for ent, url, res, text_len in pool.map(work, todo):
            stats["orgs"] += 1
            key = norm_name(ent["org_name"])
            if res.get("error") == "no_crawl_success":
                verdict = "aborted"  # no URL candidate / crawl failed -> abort (post limitations)
            elif res["is_hosting"]:
                verdict = "hosting"
            elif res.get("review"):
                verdict = "review"
            else:
                verdict = "business"
            if verdict == "hosting":
                stats["hosting"] += 1
            elif verdict == "review":
                stats["review"] += 1
            elif res.get("error"):
                stats["failed"] += 1
            else:
                stats["not_hosting"] += 1
            rec = {"org_norm": key, "org_name": ent["org_name"], "url": url, "verdict": verdict,
                   "score": res["score"], "hits": res["hits"][:10], "error": res.get("error", ""),
                   "country": ent.get("country", ""), "domain": ent.get("domains_ranked", [""])[0] if ent.get("domains_ranked") else ""}
            out.write(json.dumps(rec) + "\n")
            out.flush()
            if verdict in ("hosting", "business"):
                con.execute("""INSERT INTO org_types(name_norm,type,domain,source,score) VALUES(?,?,?,?,?)
                               ON CONFLICT(name_norm) DO UPDATE SET type=excluded.type, domain=excluded.domain,
                               source=excluded.source, score=excluded.score""",
                            (key, verdict, rec["domain"], "hosting-detect", res["score"]))
            if verdict == "hosting":
                # Promote every known WHOIS network of this organisation.
                rows = con.execute(
                    "SELECT start,end,rir FROM whois_v4 WHERE lower(name)=lower(?) OR lower(trim(name))=?",
                    (ent["org_name"], ent["org_name"].lower())).fetchall()
                ranges = set()
                for x in ent.get("ranges", []):
                    try:
                        ranges.add((int(x[0]), int(x[1])))
                    except Exception:  # noqa: BLE001
                        pass
                for s, e, _ in rows:
                    ranges.add((int(s), int(e)))
                seen_ranges = set()
                for s, e in sorted(ranges):
                    if (s, e) in seen_ranges:
                        continue
                    seen_ranges.add((s, e))
                    cidrs = range_to_cidrs(s, e)
                    cidr = cidrs[0] if cidrs else f"{s}-{e}"
                    insert_hosting_range(con, s, e, ent["org_name"], rec["domain"], "hosting-detect", 0.9)
                    tsv.write(f"{s}\t{e}\t{cidr}\t{ent['org_name']}\t{rec['domain']}\t{url}\t{res['score']:.1f}\t{ent.get('country','')}\n")
                    stats["promoted_ranges"] += 1
            elif verdict == "review":
                review.write(f"{ent['org_name']}\t{url or ''}\t{res['score']:.1f}\t{json.dumps(res['hits'][:6])}\n")
            con.commit()
            if time_limit and time.time() - t0 > time_limit:
                log(f"step6: time limit reached after {stats['orgs']}")
                break
    meta_set(con, "hosting_step6_stats", stats)
    log("step6:", stats)
    return stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--step", default="all", choices=["1", "2", "3", "4", "5", "6", "all"])
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--workers", type=int, default=0)
    ap.add_argument("--time-limit", type=int, default=0)
    args = ap.parse_args()
    if args.step in ("1", "all"):
        step1_domains(args.limit)
    if args.step in ("2", "all"):
        step2_resolve(args.limit, args.workers or 64, args.time_limit)
    if args.step in ("3", "all"):
        step3_clean()
    if args.step in ("4", "all"):
        step4_whois(args.limit, args.workers or 4, args.time_limit)
    if args.step in ("5", "all"):
        step5_url_candidates()
    if args.step in ("6", "all"):
        step6_crawl_classify(args.limit, args.workers or 8, args.time_limit)


if __name__ == "__main__":
    main()
