"""Shared helpers for the ipapi-clone data pipelines.

Standard library only (no third-party dependencies) so the pipelines run on a
bare GitHub Actions runner with `setup-python`.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import ipaddress
import json
import os
import re
import sqlite3
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
CACHE = DATA / "cache"
WORK = DATA / "work"
UA = "Mozilla/5.0 (compatible; ipapi-clone/1.0; +https://github.com/kalabilla-hp/ipapi-clone)"

for _d in (DATA, CACHE, WORK):
    _d.mkdir(parents=True, exist_ok=True)


# --------------------------------------------------------------------------
# IP helpers
# --------------------------------------------------------------------------

def ip_to_int(ip: str) -> int:
    return int(ipaddress.IPv4Address(ip))


def int_to_ip(n: int) -> str:
    return str(ipaddress.IPv4Address(n))


def cidr_to_range(cidr: str) -> tuple[int, int]:
    net = ipaddress.ip_network(cidr.strip(), strict=False)
    if net.version == 4:
        return int(net.network_address), int(net.broadcast_address)
    return net


def range_to_cidrs(start: int, end: int) -> list[str]:
    if start > end:
        return []
    nets = ipaddress.summarize_address_range(
        ipaddress.IPv4Address(start), ipaddress.IPv4Address(end)
    )
    return [str(n) for n in nets]


# Bogon / non-routable IPv4 ranges (IANA special-purpose + multicast + reserved).
# Same list as the 2023 reverse-DNS feasibility study on ipapi.is, extended
# with the remaining IANA special-purpose blocks.
BOGON_V4 = [
    ("0.0.0.0", "0.255.255.255"),
    ("10.0.0.0", "10.255.255.255"),
    ("100.64.0.0", "100.127.255.255"),
    ("127.0.0.0", "127.255.255.255"),
    ("169.254.0.0", "169.254.255.255"),
    ("172.16.0.0", "172.31.255.255"),
    ("192.0.0.0", "192.0.0.255"),
    ("192.0.2.0", "192.0.2.255"),
    ("192.31.196.0", "192.31.196.255"),
    ("192.52.193.0", "192.52.193.255"),
    ("192.88.99.0", "192.88.99.255"),
    ("192.168.0.0", "192.168.255.255"),
    ("192.175.48.0", "192.175.48.255"),
    ("198.18.0.0", "198.19.255.255"),
    ("198.51.100.0", "198.51.100.255"),
    ("203.0.113.0", "203.0.113.255"),
    ("224.0.0.0", "255.255.255.255"),
]
BOGON_V4_INT = [(ip_to_int(a), ip_to_int(b)) for a, b in BOGON_V4]


def is_bogon_v4(ip: int) -> bool:
    for a, b in BOGON_V4_INT:
        if a <= ip <= b:
            return True
    return False


def routable_v4_ranges() -> list[tuple[int, int]]:
    """The complement of BOGON_V4 within 0.0.0.0/0 (3,702,258,432 addresses)."""
    out = []
    cur = 0
    for a, b in sorted(BOGON_V4_INT):
        if cur < a:
            out.append((cur, a - 1))
        cur = max(cur, b + 1)
    if cur <= 0xFFFFFFFF:
        out.append((cur, 0xFFFFFFFF))
    return out


ROUTABLE_V4_COUNT = sum(b - a + 1 for a, b in routable_v4_ranges())


def is_bogon_v6(ip: ipaddress.IPv6Address) -> bool:
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or ip in ipaddress.ip_network("100::/64")
        or ip in ipaddress.ip_network("2001:db8::/32")
        or ip in ipaddress.ip_network("64:ff9b::/96")
    )


# --------------------------------------------------------------------------
# HTTP with on-disk cache
# --------------------------------------------------------------------------

def http_get(url: str, *, timeout: int = 120, headers: dict | None = None,
             retries: int = 3, cache: bool = True, cache_key: str | None = None) -> bytes:
    key = cache_key or hashlib.sha256(url.encode()).hexdigest()[:24]
    cpath = CACHE / key
    if cache and cpath.exists() and cpath.stat().st_size > 0:
        return cpath.read_bytes()
    hdrs = {"User-Agent": UA}
    if headers:
        hdrs.update(headers)
    last = None
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read()
            if cache:
                tmp = cpath.with_suffix(".tmp")
                tmp.write_bytes(data)
                tmp.replace(cpath)
            return data
        except Exception as exc:  # noqa: BLE001
            last = exc
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"GET {url} failed: {last}")


def http_json(url: str, **kw):
    return json.loads(http_get(url, **kw).decode("utf-8", "replace"))


def open_maybe_gz(data: bytes) -> io.TextIOBase:
    if data[:2] == b"\x1f\x8b":
        return io.TextIOWrapper(gzip.GzipFile(fileobj=io.BytesIO(data)), encoding="utf-8", errors="replace")
    return io.TextIOWrapper(io.BytesIO(data), encoding="utf-8", errors="replace")


def download_to_cache(url: str, *, timeout: int = 120, retries: int = 3, log_progress: bool = False) -> Path:
    """Download a (potentially large) file to data/cache/downloads with retries.

    Streaming multi-hundred-MB dumps directly from the RIR FTP servers over a
    single HTTP response is fragile (SSL EOF / connection reset mid-stream), so
    the file is first downloaded to disk in 1 MB chunks and then parsed from
    the local copy.
    """
    dl_dir = CACHE / "downloads"
    dl_dir.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha256(url.encode()).hexdigest()[:24]
    final = dl_dir / f"{key}.bin"
    if final.exists() and final.stat().st_size > 0:
        return final
    import shutil as _shutil
    import subprocess
    last = None
    tmp = dl_dir / f"{key}.part"
    curl = _shutil.which("curl")
    if curl:
        # curl handles TLS reconnects, HTTP/1.1 fallback and Range resume
        # (-C -) much better than urllib for multi-hundred-MB RIR dumps.
        for attempt in range(retries):
            try:
                base = [curl, "-sSL", "--fail", "--retry", "3", "--retry-all-errors", "--retry-delay", "2",
                        "--connect-timeout", "20", "--max-time", "300", "--speed-limit", "2000", "--speed-time", "30",
                        "-C", "-", "-A", UA, "-o", str(tmp)]
                try:
                    subprocess.run(base + ["--http1.1", "-4", url], check=True, timeout=330)
                except Exception:  # noqa: BLE001
                    subprocess.run(base + [url], check=True, timeout=330)
                if not tmp.exists() or tmp.stat().st_size == 0:
                    raise RuntimeError("empty download")
                tmp.replace(final)
                return final
            except Exception as exc:  # noqa: BLE001
                last = exc
                time.sleep(2.0 * (attempt + 1))
        raise RuntimeError(f"download {url} failed: {last}")
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            total = 0
            mode = "ab" if tmp.exists() else "wb"
            offset = tmp.stat().st_size if tmp.exists() else 0
            if offset:
                req.add_header("Range", f"bytes={offset}-")
            with urllib.request.urlopen(req, timeout=timeout) as resp, open(tmp, mode) as out:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    out.write(chunk)
                    total += len(chunk)
                    if log_progress and total % (64 << 20) < (1 << 20):
                        log(f"  downloaded {total/1e6:.0f} MB of {url}")
            if total == 0 and offset == 0:
                raise RuntimeError("empty download")
            tmp.replace(final)
            return final
        except Exception as exc:  # noqa: BLE001
            last = exc
            time.sleep(2.0 * (attempt + 1))
    raise RuntimeError(f"download {url} failed: {last}")


def iter_gz_url(url: str, *, timeout: int = 600, cache: bool = True, fresh: bool = False):
    """Yield lines of a (possibly gzipped) URL.

    Large dumps are downloaded to data/cache/downloads first (with retries) and
    streamed from disk, so the whole file is never held in RAM.
    """
    if cache:
        if fresh:
            key = hashlib.sha256(url.encode()).hexdigest()[:24]
            p = CACHE / "downloads" / f"{key}.bin"
            try:
                p.unlink()
            except OSError:
                pass
        path = download_to_cache(url, timeout=min(timeout, 120))
        with open(path, "rb") as fh:
            magic = fh.read(2)
            fh.seek(0)
            if magic == b"\x1f\x8b":
                stream = gzip.GzipFile(fileobj=fh)
                for raw in stream:
                    yield raw.decode("utf-8", "replace").rstrip("\r\n")
            else:
                for raw in fh:
                    yield raw.decode("utf-8", "replace").rstrip("\r\n")
        return
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if url.endswith(".gz") or resp.headers.get("Content-Type", "").startswith("application/x-gzip"):
            gz = gzip.GzipFile(fileobj=resp)
            for raw in gz:
                yield raw.decode("utf-8", "replace").rstrip("\r\n")
        else:
            for raw in resp:
                yield raw.decode("utf-8", "replace").rstrip("\r\n")


# --------------------------------------------------------------------------
# SQLite schema
# --------------------------------------------------------------------------

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);

CREATE TABLE IF NOT EXISTS whois_v4(
  start INTEGER, end INTEGER, rir TEXT,
  netname TEXT, name TEXT, domain TEXT, country TEXT, city TEXT,
  org_handle TEXT, abuse_email TEXT, abuse_name TEXT, abuse_address TEXT, abuse_phone TEXT,
  created TEXT, updated TEXT, raw TEXT, source TEXT, fetched_at INTEGER,
  type TEXT, abuser_score REAL, abuser_label TEXT,
  PRIMARY KEY(start, end, rir)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_whois_v4_start ON whois_v4(start);

CREATE TABLE IF NOT EXISTS whois_country(
  start INTEGER, end INTEGER, country TEXT, PRIMARY KEY(start, end)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_whois_country_start ON whois_country(start);

CREATE TABLE IF NOT EXISTS whois_v6(
  start TEXT, end TEXT, rir TEXT,
  netname TEXT, name TEXT, domain TEXT, country TEXT, city TEXT,
  org_handle TEXT, abuse_email TEXT, abuse_name TEXT, abuse_address TEXT, abuse_phone TEXT,
  created TEXT, updated TEXT, raw TEXT, source TEXT, fetched_at INTEGER,
  type TEXT, abuser_score REAL, abuser_label TEXT,
  PRIMARY KEY(start, end, rir)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS asn(
  asn INTEGER PRIMARY KEY,
  org TEXT, descr TEXT, country TEXT, rir TEXT, abuse TEXT, domain TEXT,
  type TEXT, created TEXT, updated TEXT, active INTEGER DEFAULT 0,
  abuser_score REAL, abuser_label TEXT
);

CREATE TABLE IF NOT EXISTS bgp_v4(
  start INTEGER, end INTEGER, prefix TEXT, asn INTEGER,
  PRIMARY KEY(start, end)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_bgp_v4_start ON bgp_v4(start);

CREATE TABLE IF NOT EXISTS bgp_v6(
  start TEXT, end TEXT, prefix TEXT, asn INTEGER,
  PRIMARY KEY(start, end)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS cloud_ranges(
  start INTEGER, end INTEGER, provider TEXT, domain TEXT, region TEXT, service TEXT,
  extra TEXT, source TEXT,
  PRIMARY KEY(start, end, provider)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_cloud_start ON cloud_ranges(start);

CREATE TABLE IF NOT EXISTS hosting_ranges(
  start INTEGER, end INTEGER, provider TEXT, domain TEXT, source TEXT, confidence REAL,
  PRIMARY KEY(start, end, provider)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_hosting_start ON hosting_ranges(start);

CREATE TABLE IF NOT EXISTS abuse_ips(
  ip INTEGER PRIMARY KEY, sources INTEGER, feeds TEXT
);
CREATE TABLE IF NOT EXISTS abuse_ranges(
  start INTEGER, end INTEGER, feed TEXT, PRIMARY KEY(start,end,feed)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS abuse_intervals(
  start INTEGER PRIMARY KEY, end INTEGER, sources INTEGER, feeds TEXT
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS abuse_feeds(feed TEXT PRIMARY KEY, lines INTEGER, ts INTEGER);

CREATE TABLE IF NOT EXISTS tor_exits(
  ip INTEGER PRIMARY KEY, last_seen INTEGER, nickname TEXT, country TEXT, as_name TEXT, is_exit INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS rdns_anonymizer_ips(
  ip INTEGER PRIMARY KEY, rule TEXT, kind TEXT, ts INTEGER
);
CREATE TABLE IF NOT EXISTS proxy_ranges(
  start INTEGER, end INTEGER, feed TEXT, PRIMARY KEY(start,end,feed)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS vpn_exits(
  start INTEGER, end INTEGER, service TEXT, url TEXT, type TEXT, last_seen INTEGER,
  region TEXT, country_code TEXT, city TEXT, lat REAL, lon REAL, hostname TEXT,
  PRIMARY KEY(start, end, service)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS geo_networks(
  start INTEGER, end INTEGER, country_code TEXT, region TEXT, city TEXT,
  lat REAL, lon REAL, granularity TEXT, tier TEXT, weight REAL, ip_count INTEGER,
  rule TEXT, accuracy TEXT,
  PRIMARY KEY(start, end, rule)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS crawlers(
  start INTEGER, end INTEGER, name TEXT, source TEXT,
  PRIMARY KEY(start, end, name)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS rdns(
  ip INTEGER PRIMARY KEY, status TEXT, hostname TEXT, fcrdns INTEGER,
  first_seen INTEGER, last_seen INTEGER
);

CREATE TABLE IF NOT EXISTS rdnz_rules(
  rule TEXT PRIMARY KEY, kind TEXT, suffix TEXT, target_country TEXT, target_region TEXT,
  target_city TEXT, lat REAL, lon REAL, ip_count INTEGER, purity REAL, promoted INTEGER,
  created INTEGER
);

CREATE TABLE IF NOT EXISTS geofeeds(
  url TEXT, start INTEGER, end INTEGER, rir TEXT, PRIMARY KEY(url, start, end)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS org_types(
  name_norm TEXT PRIMARY KEY, type TEXT, domain TEXT, source TEXT, score REAL
);
"""


def db_connect(path: Path | str | None = None) -> sqlite3.Connection:
    path = Path(path) if path else DATA / "ipdb.sqlite"
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(path), timeout=120)
    con.executescript(SCHEMA)
    for table in ("whois_v4", "whois_v6"):
        cols = {r[1] for r in con.execute(f"PRAGMA table_info({table})")}
        if "city" not in cols:
            try:
                con.execute(f"ALTER TABLE {table} ADD COLUMN city TEXT")
            except Exception:  # noqa: BLE001
                pass
    con.commit()
    return con


def meta_set(con, key: str, value) -> None:
    if not isinstance(value, str):
        value = json.dumps(value)
    con.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value))
    try:
        con.commit()
    except Exception:  # noqa: BLE001
        pass


def meta_get(con, key: str, default=None):
    row = con.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    if not row:
        return default
    try:
        return json.loads(row[0])
    except Exception:  # noqa: BLE001
        return row[0]


# --------------------------------------------------------------------------
# Domain / text helpers
# --------------------------------------------------------------------------

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")
URL_RE = re.compile(r"(?:https?://)?(?:www\.)?([a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)+)", re.I)

# Free-mail / infrastructure domains that never identify an organisation website.
BAD_DOMAINS = {
    # free-mail / consumer mailbox providers: never identify an organisation website
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "hotmail.com", "outlook.com",
    "live.com", "msn.com", "icloud.com", "me.com", "mac.com", "aol.com", "protonmail.com",
    "proton.me", "gmx.net", "gmx.de", "gmx.com", "web.de", "mail.com", "yandex.ru",
    "yandex.com", "mail.ru", "qq.com", "163.com", "126.com", "sina.com", "naver.com",
    "daum.net", "hanmail.net", "rediffmail.com", "comcast.net", "verizon.net", "att.net",
    "sbcglobal.net", "bellsouth.net", "charter.net", "cox.net", "earthlink.net",
    "btinternet.com", "sky.com", "virginmedia.com", "orange.fr", "free.fr", "wanadoo.fr",
    "laposte.net", "libero.it", "tiscali.it", "alice.it", "t-online.de", "freenet.de",
    "arcor.de", "bigpond.com", "optusnet.com.au", "telstra.com", "rogers.com", "shaw.ca",
    "telus.net", "sympatico.ca", "videotron.ca", "bell.net", "noreply.net", "invalid.com",
    # registries / placeholders
    "example.com", "example.org", "example.net", "localhost", "ripe.net", "arin.net",
    "apnic.net", "lacnic.net", "afrinic.net", "iana.org", "icann.org", "dnstap.net",
    # infrastructure / hosting-platform domains that are not the org's own website
    "amazonaws.com", "azure.com", "windows.net", "googleusercontent.com", "googlesource.com",
    "cloudfront.net", "akamaiedge.net", "herokuapp.com", "netlify.app", "vercel.app",
    "pages.dev", "wixsite.com", "squarespace.com", "wordpress.com", "blogspot.com",
    "no-reply.com", "noreply.com", "local",
}

# Domains that appear in WHOIS contact fields but are never the org website.
BAD_DOMAIN_SUFFIXES = (
    ".arpa", ".local", ".internal", ".invalid", ".example", ".test", ".localhost",
    ".ripe.net", ".arin.net", ".apnic.net", ".lacnic.net", ".afrinic.net", ".rdap.org",
    ".iana.org", ".icann.org",
)

GENERIC_NAME_WORDS = {
    "inc", "llc", "ltd", "limited", "corp", "corporation", "co", "company", "gmbh", "ag",
    "sa", "sas", "sarl", "srl", "bv", "nv", "plc", "pty", "kg", "kft", "sp", "zoo", "spa",
    "the", "of", "and", "for", "de", "la", "el", "du", "des", "les", "der", "die", "das",
    "internet", "network", "networks", "services", "service", "solutions", "solution",
    "systems", "system", "technologies", "technology", "tech", "communications",
    "communication", "telecom", "telecommunications", "group", "holdings", "holding",
    "enterprises", "enterprise", "international", "global", "hosting", "cloud", "data",
    "digital", "online", "media", "software", "it", "ict", "consulting", "agency",
    "broadband", "cable", "wireless", "mobile", "phone", "dsl", "isp", "network",
    "university", "institute", "college", "school", "hospital", "government", "ministry",
    "department", "office", "state", "city", "county", "national", "federal", "municipal",
    "public", "private", "bank", "trust", "insurance", "capital", "partners", "ventures",
}


def norm_name(s: str) -> str:
    s = (s or "").lower()
    s = re.sub(r"\(.*?\)", " ", s)
    s = re.sub(r"[^a-z0-9]+", " ", s)
    return " ".join(s.split())


def name_tokens(s: str) -> set[str]:
    return {t for t in norm_name(s).split() if len(t) >= 2}


def email_domains(text: str) -> list[str]:
    return [m.group(1).lower().strip(".") for m in EMAIL_RE.finditer(text or "")]


def is_bad_domain(domain: str) -> bool:
    d = (domain or "").lower().strip(".")
    if not d or "." not in d:
        return True
    if d in BAD_DOMAINS:
        return True
    if any(d.endswith(s) for s in BAD_DOMAIN_SUFFIXES):
        return True
    if re.fullmatch(r"[0-9.]+", d):
        return True
    return False


def domain_similarity(domain: str, org_name: str) -> float:
    """Text similarity between an organisation name and a domain label.

    Used by the hosting detection algorithm (step 5/6) to decide whether a
    domain extracted from a WHOIS record plausibly belongs to the org.
    """
    if not domain or not org_name:
        return 0.0
    label = domain.lower().split(".")[0]
    label = re.sub(r"[^a-z0-9]", "", label)
    toks = [t for t in norm_name(org_name).split() if len(t) >= 3 and t not in GENERIC_NAME_WORDS]
    if not toks:
        toks = [t for t in norm_name(org_name).split() if len(t) >= 3]
    if not toks:
        return 0.0
    joined = "".join(toks)
    best = 0.0
    for t in toks:
        if t == label:
            best = max(best, 1.0)
        elif t in label or label in t:
            best = max(best, min(len(t), len(label)) / max(len(t), len(label)) * 0.9)
        elif len(label) >= 4 and (label[:4] in t or t[:4] in label):
            best = max(best, 0.5)
    if label and (label in joined or joined in label):
        best = max(best, 0.8)
    return round(best, 3)


GEOFEED_RE = re.compile(r"geofeed\s*[:=]?\s*(https?://[^\s,;\"']+)", re.I)


def extract_geofeed_urls(texts) -> list[str]:
    """Extract RFC 8805 geofeed URLs from WHOIS remarks/description lines."""
    out = []
    for t in texts or []:
        for m in GEOFEED_RE.finditer(t or ""):
            u = m.group(1).rstrip(".)>]")
            if u not in out:
                out.append(u)
    return out


# --------------------------------------------------------------------------
# WHOIS record normalisation
# --------------------------------------------------------------------------

def pick_org_domain(record: dict) -> str:
    """Derive the organisation's domain from WHOIS contact fields.

    Priority: explicit org domain -> abuse email domain -> other email domains,
    skipping free-mail / registry / infrastructure domains.
    """
    for key in ("domain", "org_domain"):
        d = (record.get(key) or "").lower().strip(".")
        if d and not is_bad_domain(d):
            return d
    candidates = []
    for key in ("abuse_email", "email", "raw"):
        text = record.get(key) or ""
        for d in email_domains(text):
            if not is_bad_domain(d):
                candidates.append(d)
    if not candidates:
        return ""
    # Prefer the most frequent domain in the record.
    counts: dict[str, int] = {}
    for d in candidates:
        counts[d] = counts.get(d, 0) + 1
    return sorted(counts.items(), key=lambda kv: (-kv[1], len(kv[0])))[0][0]


# --------------------------------------------------------------------------
# Organisation type classification (hosting/isp/education/government/banking/business)
# --------------------------------------------------------------------------

TYPE_KEYWORDS = {
    "hosting": [
        "hosting", "host", "cloud", "datacenter", "data center", "data centre", "server",
        "servers", "vps", "dedicated", "colocation", "colo", "cdn", "content delivery",
        "ddos", "anti-ddos", "ip leasing", "ip lease", "infrastructure as a service",
        "iaas", "paas", "saas", "web hosting", "domain", "domains", "registrar",
        "compute", "instance", "edge", "platform as a service", "managed hosting",
        "google", "alphabet", "meta platforms", "fastly", "cloudflare", "warp",
        "bare metal", "leaseweb", "hetzner", "ovh", "digitalocean", "linode", "vultr",
        "amazon", "aws", "azure", "microsoft", "google cloud", "oracle cloud", "alibaba cloud",
        "tencent cloud", "cloudflare", "fastly", "akamai", "heroku", "fly.io", "ipxo",
        "qrator", "ddos-guard", "contabo", "scaleway", "upcloud", "packet", "equinix",
    ],
    "isp": [
        "internet service", "isp", "broadband", "telecom", "telecommunication", "telco",
        "cable", "dsl", "adsl", "fiber", "fibre", "fttx", "ftth", "wireless", "mobile",
        "cellular", "gsm", "lte", "4g", "5g", "network operator", "communications",
        "communication", "internet provider", "online service", "dial-up", "wifi", "wi-fi",
        "comcast", "verizon", "at&t", "charter", "vodafone", "deutsche telekom", "orange",
        "bt group", "telefonica", "t-mobile", "airtel", "jio", "telstra", "rogers", "bell canada",
    ],
    "education": [
        "university", "universitaet", "universität", "universite", "université", "universidad",
        "universidade", "college", "school", "academy", "institute of technology", "polytechnic",
        "hochschule", "fachhochschule", "education", "educational", "research institute",
        "faculty", "campus", "student", "students", "library", "school district",
        "department of education", "ministry of education", "univ.", "uni-", "uninet",
    ],
    "government": [
        "government", "ministry", "department of", "municipal", "municipality", "city of",
        "county of", "state of", "federal", "national", "authority", "agency", "council",
        "commission", "bureau", "administration", "public utility", "police", "army", "navy",
        "military", "defense", "defence", "department of defense", "ministry of",
        "republic", "commonwealth", "province", "prefecture", "embassy", "consulate",
        "court", "parliament", "senate", "treasury", "tax", "customs", "immigration",
        "kormany", "ministerio", "gobierno", "gov", "stadt", "landkreis", "kreistag",
        "verwaltung", "gemeinde", "bundes", "landes", "behoerde", "behörde",
    ],
    "banking": [
        "bank", "banking", "credit union", "insurance", "financial", "finance", "capital",
        "investment", "securities", "asset management", "payment", "payments", "credit",
        "mortgage", "savings", "sparkasse", "volksbank", "banque", "banco", "banca",
        "postbank", "raiffeisen", "cooperative bank", "commerzbank", "deutsche bank",
    ],
}

TYPE_ORDER = ("hosting", "banking", "education", "government", "isp", "business")


# Precompiled keyword index for classify_org_type: single words are matched
# against a token set (O(1)); multi-word / hyphenated keywords are substring
# checks on the normalised text.
_TYPE_INDEX = {}
for _typ, _kws in TYPE_KEYWORDS.items():
    _single = set()
    _multi = []
    for _kw in _kws:
        if " " in _kw or "-" in _kw or "&" in _kw or "." in _kw:
            _multi.append(_kw)
        else:
            _single.add(_kw)
    _TYPE_INDEX[_typ] = (_single, tuple(_multi))
_STRONG_RE = re.compile(r"\b(hosting|datacenter|data center|vps|colocation|cdn|cloud services|cloud hosting)\b")


def classify_org_type(name: str, domain: str = "", descr: str = "") -> tuple[str, float]:
    """Keyword classifier for organisation type.

    Returns (type, score). Score is the number of matched keyword hits; the
    score is used to decide whether the verdict is confident enough for
    automatic use (hosting detection step 6).
    """
    text = norm_name(f"{name} {domain.replace('.', ' ')} {descr}")
    if _STRONG_RE.search(text):
        return "hosting", 2.0
    toks = set(text.split())
    for typ in ("hosting", "banking", "education", "government", "isp"):
        single, multi = _TYPE_INDEX[typ]
        n = len(toks & single)
        if multi:
            for kw in multi:
                if kw in text:
                    n += 1
        if n > 0:
            return typ, float(n)
    return "business", 0.0


def label_abuser_score(score: float) -> str:
    """Score classification from the Abuser Score blog post."""
    pct = score * 100.0
    if pct > 20.0:
        return "Very High"
    if pct >= 3.0:
        return "High"
    if pct >= 0.85:
        return "Elevated"
    if pct >= 0.05:
        return "Low"
    return "Very Low"


def format_abuser_score(score: float) -> str:
    return f"{score:.4f} ({label_abuser_score(score)})"


# --------------------------------------------------------------------------
# Logging / CLI helpers
# --------------------------------------------------------------------------

def log(*a):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}]", *a, flush=True)


def parse_args(argv=None):
    import argparse
    p = argparse.ArgumentParser()
    return p
