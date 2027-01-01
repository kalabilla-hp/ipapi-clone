#!/usr/bin/env python3
"""Build data/country_meta.json: country names, codes, calling codes, currencies,
continents, EU membership, centroid coordinates and primary IANA timezone.

Sources: mledoze/countries (ISO 3166 metadata) and IANA zone1970.tab (the
authoritative country -> timezone mapping).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DATA, WORK, http_get, log  # noqa: E402

EU = {"AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT",
      "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE"}


def main():
    p = WORK / "countries.json"
    if not p.exists():
        p.write_bytes(http_get("https://raw.githubusercontent.com/mledoze/countries/master/countries.json",
                               cache_key="countries_json", timeout=120))
    countries = json.loads(p.read_text(encoding="utf-8"))
    tz_raw = http_get("https://raw.githubusercontent.com/eggert/tz/main/zone1970.tab",
                      cache_key="zone1970_tab", timeout=60).decode("utf-8", "replace")
    tz_by_country = {}
    tz_primary = {}
    for line in tz_raw.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        codes = parts[0].split(",")
        tz = parts[2]
        for i, c in enumerate(codes):
            c = c.upper()
            tz_by_country.setdefault(c, tz)
            if i == 0:
                tz_primary.setdefault(c, tz)
    for c, tz in tz_primary.items():
        tz_by_country[c] = tz
    meta = {}
    for c in countries:
        cca2 = (c.get("cca2") or "").upper()
        if not cca2 or len(cca2) != 2:
            continue
        latlng = c.get("latlng") or [0, 0]
        currencies = list((c.get("currencies") or {}).keys())
        calling = (c.get("idd") or {})
        root = calling.get("root", "")
        suffixes = calling.get("suffixes") or [""]
        call = (root + (suffixes[0] if len(suffixes) == 1 and len(suffixes[0]) <= 3 else "")) if root else ""
        meta[cca2] = {
            "name": c.get("name", {}).get("common", ""),
            "official": c.get("name", {}).get("official", ""),
            "cca3": c.get("cca3", ""),
            "continent": {"Africa": "AF", "Europe": "EU", "Asia": "AS", "Oceania": "OC",
                          "Antarctica": "AN"}.get(c.get("region", ""),
                          "NA" if c.get("subregion", "") in ("North America", "Central America", "Caribbean") else "SA")
                         if c.get("region", "") == "Americas" else
                         {"Africa": "AF", "Europe": "EU", "Asia": "AS", "Oceania": "OC",
                          "Antarctica": "AN"}.get(c.get("region", ""), ""),
            "region": c.get("region", ""),
            "subregion": c.get("subregion", ""),
            "calling_code": call,
            "currency_code": currencies[0] if currencies else "",
            "is_eu_member": cca2 in EU,
            "capital": (c.get("capital") or [""])[0],
            "lat": latlng[0],
            "lon": latlng[1],
            "timezone": tz_by_country.get(cca2, ""),
        }
    out = DATA / "country_meta.json"
    out.write_text(json.dumps(meta, indent=0, sort_keys=True))
    log(f"country_meta: {len(meta)} countries, {sum(1 for v in meta.values() if v['timezone'])} with timezone")


if __name__ == "__main__":
    main()
