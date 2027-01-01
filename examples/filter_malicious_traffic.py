#!/usr/bin/env python3
"""Python port of the four examples in the ipapi.is post
"How to Filter Malicious Traffic with ipapi.is".

Run:  IPAPI_BASE=http://127.0.0.1:3899 python3 examples/filter_malicious_traffic.py
"""
from __future__ import annotations

import json
import os
import urllib.parse
import urllib.request

API_BASE = os.environ.get("IPAPI_BASE", "http://127.0.0.1:3899")
KEY = os.environ.get("IPAPI_KEY", "")


def lookup(ip: str) -> dict:
    q = urllib.parse.urlencode({"q": ip, **({"key": KEY} if KEY else {})})
    with urllib.request.urlopen(f"{API_BASE}/?{q}", timeout=5) as resp:
        return json.loads(resp.read())


# Example 1 - Hosting detection (is_datacenter)
def example1(ips):
    for ip in ips:
        res = lookup(ip)
        if res.get("is_datacenter"):
            print(f'ip {ip} belongs to the hosting provider "{res.get("datacenter", {}).get("datacenter")}"')
        else:
            company = res.get("company") or {}
            print(f'ip {ip} does not belong to a hosting provider. The IP is owned by the organization '
                  f'"{company.get("name")}" with type "{company.get("type")}"')


# Example 2 - is_tor / is_abuser -> CAPTCHA
def should_show_captcha(ip: str) -> bool:
    res = lookup(ip)
    return bool(res.get("is_tor") or res.get("is_abuser"))


# Example 3 - Geolocation -> CAPTCHA for selected countries
def country_requires_captcha(ip: str, countries=("CH", "AU")) -> bool:
    res = lookup(ip)
    return (res.get("location") or {}).get("country_code") in countries


# Example 4 - is_proxy / is_vpn
def anonymized(ip: str) -> dict:
    res = lookup(ip)
    return {"proxy": bool(res.get("is_proxy")), "vpn": bool(res.get("is_vpn"))}


# Graduated countermeasures (decreasing severity):
#   block all -> block critical resources -> SMS verification -> CAPTCHA -> throttle
def policy_for(ip: str, block_countries=(), challenge_countries=()) -> str:
    res = lookup(ip)
    country = (res.get("location") or {}).get("country_code")
    if country in block_countries:
        return "block"
    if country in challenge_countries or res.get("is_abuser") or res.get("is_tor"):
        return "captcha"
    if res.get("is_vpn") or res.get("is_proxy") or res.get("is_datacenter"):
        return "challenge_or_throttle"
    return "allow"


if __name__ == "__main__":
    example1(["67.202.45.218", "77.56.51.229", "133.18.197.52", "89.187.173.68", "108.36.82.42", "45.147.249.251"])
