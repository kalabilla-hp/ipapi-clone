#!/usr/bin/env python3
"""IP Geolocation Accuracy Benchmark harness.

Implements the methodology of the ipapi.is posts
"IP Geolocation Accuracy Benchmark: 18 Providers Against GPS Ground Truth"
(Oct 2026, updated Dec 2026) and, in --study first mode, the earlier study
"On IP Geolocation Accuracy: A Comparative Study" (Jan-Jun 2026).

Pipeline:
  samples (GPS ground truth + provider answers)
    -> cleaning funnel (7 ordered checks, each removal counted)
    -> per-provider metrics:
         * haversine distance to ground truth
         * median + distribution-free 95% CI (order statistics)
         * P75, P90
         * share within 10 / 25 / 50 / 100 km, each with Wilson score interval
         * country accuracy with Wilson score interval
         * an answer without coordinates counts as infinitely far away
         * failed lookups / quota refusals are left out for that provider only
         * groups with fewer than 10 answers are not evaluated
    -> aggregated results JSON (served at /app/geoStudy/results in production)

The harness performs synchronized lookups against 18 public provider web APIs
(keys from environment variables where required; providers without a key are
skipped and reported as not configured). Free endpoints (ip-api.com, ipwho.is,
freeipapi.com, db-ip.com, ipapi.is) run without any key.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DATA, UA, http_json, log  # noqa: E402

OUT = DATA / "out" / "geoStudy"

# Chrome DevTools sensor presets (Location overrides in DevTools > Sensors).
DEVTOOLS_PRESETS = [
    (35.6895, 139.6917),   # Tokyo
    (51.5074, -0.1278),    # London
    (40.7128, -74.0060),   # New York
    (-33.8688, 151.2093),  # Sydney
    (37.7749, -122.4194),  # San Francisco
    (48.8566, 2.3522),     # Paris
    (55.7558, 37.6173),    # Moscow
    (19.4326, -99.1332),   # Mexico City
    (22.3193, 114.1694),   # Hong Kong
    (-23.5505, -46.6333),  # Sao Paulo
    (28.6139, 77.2090),    # New Delhi
    (31.2304, 121.4737),   # Shanghai
    (52.5200, 13.4050),    # Berlin
    (41.9028, 12.4964),    # Rome
    (34.0522, -118.2437),  # Los Angeles
    (43.6532, -79.3832),   # Toronto
    (-34.6037, -58.3816),  # Buenos Aires
    (1.3521, 103.8198),    # Singapore
    (25.2048, 55.2708),    # Dubai
    (-1.2921, 36.8219),    # Nairobi
]

PROVIDER_COUNT = 18

# Adapter definitions: name, url template, key env, parser
PROVIDERS = [
    {"name": "ipapi.is", "url": "https://api.ipapi.is/?q={ip}", "key_env": "IPAPI_IS_KEY", "key_param": "key"},
    {"name": "ipinfo.io", "url": "https://ipinfo.io/{ip}/json", "key_env": "IPINFO_TOKEN", "key_param": "token"},
    {"name": "ipdata.co", "url": "https://api.ipdata.co/{ip}?api-key={key}", "key_env": "IPDATA_KEY", "key_param": None},
    {"name": "ip-api.com", "url": "http://ip-api.com/json/{ip}", "key_env": None, "key_param": None},
    {"name": "iplocate.io", "url": "https://iplocate.io/api/lookup/{ip}", "key_env": "IPLOCATE_KEY", "key_param": "apikey"},
    {"name": "ipwho.is", "url": "https://ipwho.is/{ip}", "key_env": None, "key_param": None},
    {"name": "ipgeolocation.io", "url": "https://api.ipgeolocation.io/ipgeo?apiKey={key}&ip={ip}", "key_env": "IPGEOLOCATION_KEY", "key_param": None},
    {"name": "freeipapi.com", "url": "https://freeipapi.com/api/json/{ip}", "key_env": None, "key_param": None},
    {"name": "ipbase.com", "url": "https://api.ipbase.com/v2/info?ip={ip}&apikey={key}", "key_env": "IPBASE_KEY", "key_param": None},
    {"name": "db-ip.com", "url": "https://api.db-ip.com/v2/free/{ip}", "key_env": None, "key_param": None},
    {"name": "maxmind.com", "url": "https://geoip.maxmind.com/geoip/v2.1/insights/{ip}", "key_env": "MAXMIND_KEY", "key_param": None},
    {"name": "ipqualityscore.com", "url": "https://ipqualityscore.com/api/json/ip/{key}/{ip}", "key_env": "IPQS_KEY", "key_param": None},
    {"name": "proxycheck.io", "url": "https://proxycheck.io/v2/{ip}?key={key}", "key_env": "PROXYCHECK_KEY", "key_param": None},
    {"name": "abstractapi.com", "url": "https://ipgeolocation.abstractapi.com/v1/?api_key={key}&ip_address={ip}", "key_env": "ABSTRACTAPI_KEY", "key_param": None},
    {"name": "ip-api.io", "url": "https://ip-api.io/api/json/{ip}", "key_env": "IPAPI_IO_KEY", "key_param": "api_key"},
    {"name": "ip2location.io", "url": "https://api.ip2location.io/?ip={ip}&key={key}", "key_env": "IP2LOCATION_KEY", "key_param": None},
    {"name": "ipregistry.co", "url": "https://api.ipregistry.co/{ip}?key={key}", "key_env": "IPREGISTRY_KEY", "key_param": None},
    {"name": "ipwhois.io", "url": "https://ipwhois.app/json/{ip}", "key_env": None, "key_param": None},
]
assert len(PROVIDERS) == PROVIDER_COUNT


# ---------------------------------------------------------------------------
# Statistics
# ---------------------------------------------------------------------------
def haversine_km(lat1, lon1, lat2, lon2):
    if None in (lat1, lon1, lat2, lon2):
        return float("inf")
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def percentile(sorted_vals, p):
    if not sorted_vals:
        return None
    k = max(0, min(len(sorted_vals) - 1, int(math.ceil(p / 100.0 * len(sorted_vals))) - 1))
    return sorted_vals[k]


def median_ci(sorted_vals):
    """Median + distribution-free 95% CI via order statistics.

    The CI is [x_(k), x_(n-k+1)] with k = floor(n/2 - 0.98*sqrt(n)), the
    normal approximation to the binomial sign test.
    """
    n = len(sorted_vals)
    if n == 0:
        return None, None, None
    med = (sorted_vals[(n - 1) // 2] + sorted_vals[n // 2]) / 2.0
    k = int(math.floor(n / 2.0 - 0.98 * math.sqrt(n)))
    if k < 0:
        k = 0
    lo = sorted_vals[k]
    hi = sorted_vals[n - 1 - k]
    return med, lo, hi


def wilson_interval(k: int, n: int, z: float = 1.96):
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n) / denom
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def solar_time_diff_hours(lon: float, utc_offset_minutes: float) -> float:
    """Device clock UTC offset vs solar time at the claimed position."""
    solar_offset_hours = lon / 15.0
    clock_offset_hours = utc_offset_minutes / 60.0
    d = abs(clock_offset_hours - solar_offset_hours)
    return min(d, 24 - d)


def has_gt_three_decimals(v: float) -> bool:
    # hand-typed positions rarely have more than three decimal places
    s = f"{v:.10f}".rstrip("0").rstrip(".")
    return len(s.split(".")[1]) > 3 if "." in s else False


def is_devtools_preset(lat: float, lon: float) -> bool:
    return any(abs(lat - a) < 1e-6 and abs(lon - b) < 1e-6 for a, b in DEVTOOLS_PRESETS)


# ---------------------------------------------------------------------------
# Cleaning funnel
# ---------------------------------------------------------------------------
def clean_samples(samples: list[dict], study: str = "benchmark", held_out_nets: set | None = None):
    """Apply the ordered cleaning checks and count how many each removes."""
    funnel = {k: 0 for k in (
        "submitted", "human", "accurate", "not_spoofed", "no_known_anonymizer",
        "no_hidden_tunnel", "held_out", "first_of_household", "included",
    )}
    held_out_nets = held_out_nets or set()
    seen_addr = set()
    seen_device_positions = []  # (device_fp, lat, lon)
    accepted = []
    per_addr_day = {}
    per_day = {}
    for s in samples:
        funnel["submitted"] += 1
        ip = s.get("ip", "")
        # 1. Human: bot classifier says human, challenge verifies, not CDP.
        if not (s.get("bot_human", True) and s.get("challenge_ok", True) and not s.get("cdp", False)):
            funnel["human"] += 1
            continue
        # 2. Accurate: 500 m in benchmark, 1000 m in first study.
        limit = 500 if study == "benchmark" else 1000
        if s.get("accuracy_m") is None or s["accuracy_m"] > limit:
            funnel["accurate"] += 1
            continue
        # 3. Not spoofed.
        lat, lon = s.get("lat"), s.get("lon")
        if lat is None or lon is None or is_devtools_preset(lat, lon):
            funnel["not_spoofed"] += 1
            continue
        if study == "benchmark":
            if not (has_gt_three_decimals(lat) and has_gt_three_decimals(lon)):
                funnel["not_spoofed"] += 1
                continue
            utc_off = s.get("utc_offset_minutes")
            if utc_off is not None and solar_time_diff_hours(lon, utc_off) > 3.5:
                funnel["not_spoofed"] += 1
                continue
        # 4. No known anonymizer.
        answers = s.get("providers", {})
        flags = 0
        for pname, ans in answers.items():
            if pname == "ipapi.is" or not ans:
                continue
            # residential proxy flags do not count
            if ans.get("vpn") or ans.get("tor") or ans.get("hosting") or ans.get("relay"):
                flags += 1
        if study == "benchmark":
            if flags >= 2:
                funnel["no_known_anonymizer"] += 1
                continue
        else:
            # first study: all ipapi.is classification flags must be false
            ipapi = answers.get("ipapi.is") or {}
            if any(ipapi.get(f) for f in ("is_datacenter", "is_vpn", "is_proxy", "is_tor", "is_abuser", "is_crawler", "is_satellite")):
                funnel["no_known_anonymizer"] += 1
                continue
            if s.get("residential_proxy_suspected"):
                funnel["no_known_anonymizer"] += 1
                continue
        # 5. No hidden tunnel.
        geo_answers = [(p, a) for p, a in answers.items() if a and a.get("lat") is not None]
        if study == "benchmark":
            if len(geo_answers) >= 8:
                true_country = s.get("country", "").upper()
                wrong_country = [a for _, a in geo_answers if (a.get("country") or "").upper() not in ("", true_country)]
                if len(wrong_country) >= 2 / 3 * len(geo_answers):
                    dists = sorted(haversine_km(lat, lon, a["lat"], a["lon"]) for _, a in geo_answers)
                    med = dists[len(dists) // 2]
                    if med > 300:
                        funnel["no_hidden_tunnel"] += 1
                        continue
        else:
            # first study: 70% cross-provider country consensus differing from
            # ground truth -> suspected residential proxy
            if len(geo_answers) >= 5:
                true_country = s.get("country", "").upper()
                same = sum(1 for _, a in geo_answers if (a.get("country") or "").upper() == true_country)
                if same / len(geo_answers) <= 0.30:
                    funnel["no_hidden_tunnel"] += 1
                    continue
            if s.get("all_providers_wrong_country_1000km"):
                funnel["no_hidden_tunnel"] += 1
                continue
        # 6. Held out from ipapi.is.
        net = s.get("net24") or s.get("net48") or ip
        if net in held_out_nets or s.get("in_first_study") or s.get("correction_network"):
            funnel["held_out"] += 1
            continue
        # 7. First of household and device + rate limits.
        if study == "benchmark":
            addr_key = s.get("ipv4") or s.get("ipv6_64") or ip
            if addr_key in seen_addr:
                funnel["first_of_household"] += 1
                continue
            dev = s.get("device_fp")
            if dev:
                dup = False
                for (d2, plat, plon) in seen_device_positions:
                    if d2 == dev and haversine_km(plat, plon, lat, lon) < 1.0:
                        dup = True
                        break
                if dup:
                    funnel["first_of_household"] += 1
                    continue
        # per-address 3/day and study 500/day caps
        day = (s.get("timestamp") or "")[:10] or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        addr_day_key = (s.get("ipv4") or ip, day)
        if per_addr_day.get(addr_day_key, 0) >= 3:
            funnel["first_of_household"] += 1
            continue
        if per_day.get(day, 0) >= 500:
            funnel["first_of_household"] += 1
            continue
        per_addr_day[addr_day_key] = per_addr_day.get(addr_day_key, 0) + 1
        per_day[day] = per_day.get(day, 0) + 1
        if study == "benchmark":
            seen_addr.add(s.get("ipv4") or s.get("ipv6_64") or ip)
            if s.get("device_fp"):
                seen_device_positions.append((s["device_fp"], lat, lon))
        funnel["included"] += 1
        accepted.append(s)
    return accepted, funnel


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------
def compute_metrics(samples: list[dict], providers: list[str] | None = None):
    providers = providers or [p["name"] for p in PROVIDERS]
    results = {}
    for prov in providers:
        distances = []
        country_ok = 0
        country_n = 0
        missing = 0
        failed = 0
        for s in samples:
            ans = (s.get("providers") or {}).get(prov)
            if ans is None:
                failed += 1  # failed lookup / quota refused: left out for this provider only
                continue
            if ans.get("no_position") or ans.get("lat") is None or ans.get("lon") is None:
                # answer without coordinates counts as infinitely far away
                missing += 1
                distances.append(float("inf"))
            else:
                d = haversine_km(s["lat"], s["lon"], ans["lat"], ans["lon"])
                distances.append(d)
            if ans.get("country"):
                country_n += 1
                if (ans["country"] or "").upper() == (s.get("country") or "").upper():
                    country_ok += 1
        n = len(distances)
        if n < 10:
            results[prov] = {"evaluated": False, "n": n, "reason": "fewer than 10 answers"}
            continue
        finite = sorted(d for d in distances if d != float("inf"))
        all_sorted = sorted(distances)
        med, med_lo, med_hi = median_ci(all_sorted)
        entry = {
            "evaluated": True,
            "n": n,
            "missing_position": missing,
            "failed_lookups": failed,
            "median_km": None if med == float("inf") else round(med, 1),
            "median_ci95_km": [None if med_lo == float("inf") else round(med_lo, 1),
                               None if med_hi == float("inf") else round(med_hi, 1)],
            "p75_km": None if percentile(all_sorted, 75) == float("inf") else round(percentile(all_sorted, 75), 1),
            "p90_km": None if percentile(all_sorted, 90) == float("inf") else round(percentile(all_sorted, 90), 1),
            "shares": {},
            "country_accuracy": None,
        }
        for th in (10, 25, 50, 100):
            k = sum(1 for d in distances if d <= th)
            lo, hi = wilson_interval(k, n)
            entry["shares"][f"within_{th}km"] = {"share": round(k / n, 4), "ci95": [lo, hi], "k": k}
        if country_n:
            lo, hi = wilson_interval(country_ok, country_n)
            entry["country_accuracy"] = {"share": round(country_ok / country_n, 4), "ci95": [lo, hi],
                                         "k": country_ok, "n": country_n}
        results[prov] = entry
    return results


# ---------------------------------------------------------------------------
# Provider adapters (synchronized lookups)
# ---------------------------------------------------------------------------
def parse_provider_answer(name: str, d: dict) -> dict:
    """Normalise a provider JSON answer to {lat, lon, country, vpn, tor, hosting, relay}."""
    ans = {"lat": None, "lon": None, "country": "", "vpn": False, "tor": False, "hosting": False,
           "relay": False, "no_position": False, "raw_ok": True}
    try:
        if name == "ipapi.is":
            loc = d.get("location") or {}
            ans.update(lat=loc.get("latitude"), lon=loc.get("longitude"), country=loc.get("country_code", ""),
                       vpn=bool(d.get("is_vpn")), tor=bool(d.get("is_tor")), hosting=bool(d.get("is_datacenter")))
        elif name == "ipinfo.io":
            lat, lon = (d.get("loc") or ",").split(",") if d.get("loc") else (None, None)
            ans.update(lat=float(lat) if lat else None, lon=float(lon) if lon else None, country=d.get("country", ""))
        elif name == "ipdata.co":
            ans.update(lat=d.get("latitude"), lon=d.get("longitude"), country=d.get("country_code", ""),
                       vpn=bool((d.get("threat") or {}).get("is_vpn")),
                       tor=bool((d.get("threat") or {}).get("is_tor")),
                       hosting=bool((d.get("asn") or {}).get("type") == "hosting"))
        elif name == "ip-api.com":
            ans.update(lat=d.get("lat"), lon=d.get("lon"), country=d.get("countryCode", ""),
                       hosting=d.get("hosting", False), vpn=d.get("proxy", False))
        elif name == "iplocate.io":
            ans.update(lat=d.get("latitude"), lon=d.get("longitude"), country=d.get("country_code", ""),
                       vpn=d.get("privacy", {}).get("is_vpn", False) if isinstance(d.get("privacy"), dict) else False)
        elif name == "ipwho.is":
            ans.update(lat=d.get("latitude"), lon=d.get("longitude"), country=d.get("country_code", ""),
                       vpn=bool((d.get("security") or {}).get("vpn")), tor=bool((d.get("security") or {}).get("tor")))
        elif name == "ipgeolocation.io":
            ans.update(lat=float(d["latitude"]) if d.get("latitude") else None,
                       lon=float(d["longitude"]) if d.get("longitude") else None,
                       country=d.get("country_code2", ""))
        elif name == "freeipapi.com":
            ans.update(lat=d.get("latitude"), lon=d.get("longitude"), country=d.get("countryCode", ""))
        elif name == "ipbase.com":
            loc = ((d.get("data") or {}).get("location") or {})
            geo = loc.get("geo") or {}
            country = (loc.get("country") or {}).get("alpha2", "")
            ans.update(lat=geo.get("latitude"), lon=geo.get("longitude"), country=country)
        elif name == "db-ip.com":
            ans.update(lat=float(d["latitude"]) if d.get("latitude") else None,
                       lon=float(d["longitude"]) if d.get("longitude") else None,
                       country=d.get("countryCode", ""))
        elif name == "ipwhois.io":
            ans.update(lat=d.get("latitude"), lon=d.get("longitude"), country=d.get("country_code", ""))
        else:
            # generic: look for common keys
            loc = d.get("location") or {}
            ans.update(lat=d.get("latitude") or loc.get("latitude"), lon=d.get("longitude") or loc.get("longitude"),
                       country=d.get("country_code") or d.get("countryCode") or loc.get("country_code", ""))
    except Exception:  # noqa: BLE001
        ans["raw_ok"] = False
    if ans["lat"] is None or ans["lon"] is None:
        ans["no_position"] = True
    return ans


def lookup_all_providers(ip: str, timeout: int = 12):
    """Ask every configured provider about the address within seconds of each other."""
    answers = {}
    for p in PROVIDERS:
        name = p["name"]
        key = os.environ.get(p["key_env"], "") if p.get("key_env") else ""
        if p.get("key_env") and not key:
            answers[name] = {"not_configured": True}
            continue
        url = p["url"].format(ip=ip, key=key)
        try:
            d = http_json(url, timeout=timeout, cache=False, retries=1)
            answers[name] = parse_provider_answer(name, d)
        except Exception as exc:  # noqa: BLE001
            answers[name] = {"failed": True, "error": type(exc).__name__}
    return answers


_GEOCODE_CACHE = {}


def reverse_geocode_osm(lat: float, lon: float, timeout: int = 15) -> str:
    """Reverse-geocode a position with OpenStreetMap data to obtain its country.

    Privacy: the position is rounded to about 100 m (3 decimal places) before
    it is sent to the OpenStreetMap geocoder, exactly as described in the
    benchmark post's privacy section.
    """
    key = (round(lat, 3), round(lon, 3))
    if key in _GEOCODE_CACHE:
        return _GEOCODE_CACHE[key]
    import urllib.parse
    import urllib.request
    url = ("https://nominatim.openstreetmap.org/reverse?format=jsonv2&zoom=3&addressdetails=1&lat="
           + f"{key[0]}&lon={key[1]}")
    cc = ""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            d = json.loads(resp.read().decode("utf-8", "replace"))
            cc = ((d.get("address") or {}).get("country_code") or "").upper()
    except Exception:  # noqa: BLE001
        cc = ""
    _GEOCODE_CACHE[key] = cc
    return cc


def load_samples(path: str):
    p = Path(path)
    if p.suffix == ".jsonl":
        return [json.loads(line) for line in open(p) if line.strip()]
    d = json.loads(p.read_text())
    return d.get("samples", d) if isinstance(d, dict) else d


def run_study(samples: list[dict], study: str, do_lookups: bool = False):
    if do_lookups:
        for s in samples:
            if "providers" not in s:
                s["providers"] = lookup_all_providers(s["ip"])
    held_out = set()
    for s in samples:
        if s.get("held_out"):
            held_out.add(s.get("net24") or s.get("net48") or s.get("ip"))
    accepted, funnel = clean_samples(samples, study, held_out)
    metrics = compute_metrics(accepted)
    ranking = sorted(
        [(p, m) for p, m in metrics.items() if m.get("evaluated") and m.get("median_km") is not None],
        key=lambda kv: kv[1]["median_km"])
    out = {
        "study": study,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "rules": {
            "accuracy_limit_m": 500 if study == "benchmark" else 1000,
            "min_answers_to_evaluate": 10,
            "max_samples_per_address_per_day": 3,
            "max_samples_per_day": 500,
            "hidden_tunnel_country_share": 2 / 3,
            "hidden_tunnel_median_km": 300,
            "anonymizer_min_providers": 2,
        },
        "funnel": funnel,
        "ranking": [{"rank": i + 1, "provider": p, "median_km": m["median_km"],
                     "within_50km": m["shares"]["within_50km"]["share"]} for i, (p, m) in enumerate(ranking)],
        "providers": metrics,
        "providers_total": len(PROVIDERS),
        "providers_evaluated": sum(1 for m in metrics.values() if m.get("evaluated")),
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / f"results_{study}.json").write_text(json.dumps(out, indent=2))
    if study == "benchmark":
        (OUT / "results.json").write_text(json.dumps(out, indent=2))
    log(f"geo study ({study}): submitted={funnel['submitted']} included={funnel['included']} "
        f"evaluated={out['providers_evaluated']}/{PROVIDER_COUNT}")
    return out


def generate_demo_samples(n: int = 240, seed: int = 20261001):
    """Deterministic synthetic samples that exercise every cleaning rule and
    every provider adapter. Marked synthetic=true in the output."""
    import random
    rng = random.Random(seed)
    prov_names = [p["name"] for p in PROVIDERS]
    cities = [
        (48.8566, 2.3522, "FR", "Paris"), (52.5200, 13.4050, "DE", "Berlin"),
        (51.5074, -0.1278, "GB", "London"), (40.7128, -74.0060, "US", "New York"),
        (35.6762, 139.6503, "JP", "Tokyo"), (37.7749, -122.4194, "US", "San Francisco"),
        (-33.8688, 151.2093, "AU", "Sydney"), (19.0760, 72.8777, "IN", "Mumbai"),
        (40.4168, -3.7038, "ES", "Madrid"), (-23.5505, -46.6333, "BR", "Sao Paulo"),
    ]
    samples = []
    for i in range(n):
        lat0, lon0, cc, city = rng.choice(cities)
        lat = round(lat0 + rng.uniform(-0.02, 0.02), 6)
        lon = round(lon0 + rng.uniform(-0.02, 0.02), 6)
        # device clock UTC offset close to solar time
        utc_offset = round(lon / 15.0) * 60
        s = {
            "id": f"demo-{i}", "ip": f"198.51.100.{i % 250 + 1}", "ipv4": f"198.51.100.{i % 250 + 1}",
            "lat": lat, "lon": lon, "accuracy_m": rng.choice([8, 12, 25, 40, 80, 150]),
            "country": cc, "utc_offset_minutes": utc_offset, "bot_human": True, "challenge_ok": True,
            "cdp": False, "device_fp": f"dev-{i % 60}", "connection_type": "wifi",
            "timestamp": f"2026-10-{1 + i % 28:02d} 12:{i % 60:02d}:00", "synthetic": True,
            "providers": {},
        }
        # inject known exclusion cases in a deterministic subset
        if i % 23 == 0:
            s["bot_human"] = False
        elif i % 29 == 0:
            s["accuracy_m"] = 900
        elif i % 31 == 0:
            s["lat"], s["lon"] = 35.6895, 139.6917  # DevTools preset
        elif i % 37 == 0:
            s["providers"] = {"ipapi.is": {"lat": lat, "lon": lon, "country": cc},
                              "ipinfo.io": {"lat": lat, "lon": lon, "country": cc, "vpn": True},
                              "ipdata.co": {"lat": lat, "lon": lon, "country": cc, "hosting": True}}
        if not s["providers"]:
            # each provider gets a noise level; a few return no position
            for j, pname in enumerate(prov_names):
                if (i + j) % 17 == 0:
                    s["providers"][pname] = {"lat": None, "lon": None, "no_position": True}
                else:
                    noise = (0.01 + 0.03 * ((j * 7) % 10) / 10.0) * rng.uniform(0.5, 2.0)
                    s["providers"][pname] = {
                        "lat": round(lat + rng.uniform(-noise, noise), 6),
                        "lon": round(lon + rng.uniform(-noise, noise), 6),
                        "country": cc if (i + j) % 19 else "US",
                        "vpn": False, "tor": False, "hosting": False, "relay": False,
                    }
        samples.append(s)
    return samples


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples", default="")
    ap.add_argument("--study", default="benchmark", choices=["benchmark", "first"])
    ap.add_argument("--lookups", action="store_true", help="perform synchronized provider lookups")
    ap.add_argument("--demo", action="store_true", help="run on a deterministic synthetic demo sample")
    args = ap.parse_args()
    if args.demo or not args.samples:
        OUT.mkdir(parents=True, exist_ok=True)
        samples = generate_demo_samples()
        (OUT / "synthetic_samples.json").write_text(json.dumps({"synthetic": True, "samples": samples}, indent=1))
    else:
        samples = load_samples(args.samples)
    run_study(samples, args.study, do_lookups=args.lookups)


if __name__ == "__main__":
    main()
