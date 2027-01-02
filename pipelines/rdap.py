#!/usr/bin/env python3
"""Minimal RDAP client + response normaliser (standard library only).

Used by whois_scraper.py to query single networks where the RIR does not
publish a bulk WHOIS database (ARIN, LACNIC owner data) and to fill the gaps
in the address space, exactly as described in the ipapi.is post
"Scraping the complete IPv4 WHOIS Address Space".
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
import urllib.error
import urllib.request
from functools import lru_cache
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import UA, extract_geofeed_urls, http_get, log, pick_org_domain  # noqa: E402

IANA_V4 = "https://data.iana.org/rdap/ipv4.json"
IANA_V6 = "https://data.iana.org/rdap/ipv6.json"

RIR_RDAP = {
    "arin": "https://rdap.arin.net/registry/ip/",
    "ripe": "https://rdap.db.ripe.net/ip/",
    "apnic": "https://rdap.apnic.net/ip/",
    "lacnic": "https://rdap.lacnic.net/rdap/ip/",
    "afrinic": "https://rdap.afrinic.net/rdap/ip/",
}


@lru_cache(maxsize=4)
def _bootstrap(version: int):
    data = json.loads(http_get(IANA_V4 if version == 4 else IANA_V6, cache_key=f"iana_rdap_v{version}"))
    services = []
    for svc in data.get("services", []):
        prefixes = [ipaddress.ip_network(p) for p in svc[0]]
        services.append((prefixes, svc[1]))
    return services


def rdap_url_for(ip_str: str) -> str | None:
    ip = ipaddress.ip_address(ip_str)
    for prefixes, urls in _bootstrap(ip.version):
        for p in prefixes:
            if ip in p:
                return urls[0].rstrip("/") + "/ip/" + ip_str
    return None


def vcard_lookup(vcard, key: str) -> str:
    """Extract a vCard property value (fn, org, email, tel, adr label)."""
    try:
        props = vcard[1]
    except Exception:  # noqa: BLE001
        return ""
    for entry in props:
        if not isinstance(entry, list) or len(entry) < 4:
            continue
        if entry[0] != key:
            continue
        params, val = entry[1], entry[3]
        if key == "adr":
            if isinstance(params, dict) and params.get("label"):
                return str(params["label"]).replace("\n", ", ").strip()
            if isinstance(val, list):
                return ", ".join(x for x in val if x)
        if isinstance(val, list):
            return ", ".join(str(x) for x in val if x)
        return str(val)
    return ""


HANDLE_RE = re.compile(r"^[A-Za-z0-9]+(-[A-Za-z0-9]+)*-(MNT|RIPE|ARIN|APNIC|LACNIC|AFRINIC|AP|NIC)$", re.I)
GENERIC_PERSON_RE = re.compile(r"(technical staff|abuse contact|abuse role|admin(istrative)? contact|noc$|network operations|hostmaster|ip admin|ipam|ripe ncc|not available)", re.I)


def looks_like_handle(name: str) -> bool:
    return bool(name) and (bool(HANDLE_RE.match(name.strip())) or name.strip().upper() == name.strip() and "-" in name and " " not in name)


def clean_entity_name(name: str) -> str:
    n = (name or "").strip()
    n = re.sub(r"\s+(technical staff|technical contact|administrative contact|abuse contact|abuse role|network operations center)$", "", n, flags=re.I)
    return n.strip()


def _walk_entities(entities, out: dict, depth=0):
    if depth > 5:
        return
    for ent in entities or []:
        roles = [r.lower() for r in ent.get("roles", [])]
        vc = ent.get("vcardArray")
        org = vcard_lookup(vc, "org") if vc else ""
        fn = vcard_lookup(vc, "fn") if vc else ""
        email = vcard_lookup(vc, "email") if vc else ""
        tel = vcard_lookup(vc, "tel") if vc else ""
        adr = vcard_lookup(vc, "adr") if vc else ""
        name = org or fn
        good_name = bool(name) and not looks_like_handle(name) and not GENERIC_PERSON_RE.search(name)
        if "abuse" in roles and not out.get("abuse_email"):
            out["abuse_email"] = email
            out["abuse_name"] = clean_entity_name(name) if name else fn
            out["abuse_address"] = adr
            out["abuse_phone"] = tel
        if "registrant" in roles and name and not out.get("org"):
            if good_name:
                out["org"] = clean_entity_name(name)
                out["address"] = adr
                out["phone"] = tel
            elif not out.get("org_handle_fallback"):
                out["org_handle_fallback"] = name
        if any(r in roles for r in ("administrative", "technical")) and name and not out.get("org"):
            # RIPE RDAP often only exposes the registrant's mntner handle; the
            # admin/tech contact name then carries the organisation name
            # (e.g. "Datacamp Ltd. technical staff").
            cleaned = clean_entity_name(name)
            if cleaned and not looks_like_handle(cleaned) and not GENERIC_PERSON_RE.search(cleaned):
                out["org_admin_fallback"] = cleaned
        if ent.get("entities"):
            _walk_entities(ent["entities"], out, depth + 1)
    return out


def parse_rdap(d: dict) -> dict:
    """Normalise an RDAP network object into our WHOIS record shape."""
    start = d.get("startAddress", "")
    end = d.get("endAddress", "")
    out = {
        "start": start, "end": end,
        "netname": d.get("name") or d.get("handle") or "",
        "name": "", "domain": "", "country": (d.get("country") or "").upper(),
        "org_handle": d.get("handle") or "",
        "abuse_email": "", "abuse_name": "", "abuse_address": "", "abuse_phone": "",
        "created": "", "updated": "", "raw": json.dumps(d)[:400],
        "handle": d.get("handle") or "",
        "geofeed": "", "city": "",
    }
    remarks = []
    for rm in d.get("remarks", []) or []:
        desc = rm.get("description")
        if isinstance(desc, list):
            remarks.extend(str(x) for x in desc)
        elif desc:
            remarks.append(str(desc))
    gfs = extract_geofeed_urls(remarks)
    if gfs:
        out["geofeed"] = ",".join(gfs)
    for ev in d.get("events", []):
        action = (ev.get("eventAction") or "").lower()
        date = (ev.get("eventDate") or "")[:10]
        if action == "registration" and not out["created"]:
            out["created"] = date
        if action in ("last changed", "last update of rdap database") and date:
            out["updated"] = max(out["updated"], date)
    ents = _walk_entities(d.get("entities", []), {})
    out["name"] = ents.get("org", "") or ents.get("org_admin_fallback", "")
    out["abuse_email"] = ents.get("abuse_email", "")
    out["abuse_name"] = ents.get("abuse_name", "") or out["name"]
    out["abuse_address"] = ents.get("abuse_address", "") or ents.get("address", "")
    out["abuse_phone"] = ents.get("abuse_phone", "") or ents.get("phone", "")
    out["domain"] = pick_org_domain(out)
    # ARIN customer delegation records: the entity handle / name often is the
    # customer ("CustName"); vcard org/fn covers it.
    if not out["name"]:
        # fall back to any remark / role description
        for ent in d.get("entities", []):
            roles = [r.lower() for r in ent.get("roles", [])]
            if "cust" in roles or "customer" in roles:
                vc = ent.get("vcardArray")
                out["name"] = vcard_lookup(vc, "org") or vcard_lookup(vc, "fn")
                if out["name"]:
                    break
    return out


def rdap_lookup(ip_str: str, timeout: int = 20, retries: int = 2):
    """Query the authoritative RDAP server for an IP. Returns (record, error)."""
    url = rdap_url_for(ip_str)
    if not url:
        return None, "no_rdap_bootstrap"
    last = ""
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/rdap+json"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                d = json.loads(resp.read().decode("utf-8", "replace"))
            return parse_rdap(d), None
        except urllib.error.HTTPError as exc:
            last = f"http_{exc.code}"
            if exc.code in (400, 404):
                return None, last
            if exc.code == 429:
                time.sleep(1.0 * (attempt + 1) + (hash(ip_str) % 7) / 10.0)
                continue
        except Exception as exc:  # noqa: BLE001
            last = type(exc).__name__
        time.sleep(0.8 * (attempt + 1))
    return None, last
