#!/usr/bin/env python3
"""Website text classification for hosting-provider detection (step 6).

Implements the text-classification stage of the ipapi.is post
"An Algorithm to Detect Hosting Providers and their IP Ranges":

  * crawl a candidate organisation website (HTML only, short timeout, polite)
  * extract visible text
  * score hosting keywords (multi-lingual lexicon, because the website language
    can be any language; optional automatic translation hook is provided)
  * classify as hosting provider when enough keywords hit; weak scores go to a
    human-verification list instead of being auto-promoted (false positives are
    much more expensive than false negatives).
"""
from __future__ import annotations

import html
import re
import socket
import ssl
import urllib.error
import urllib.request
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import UA, log  # noqa: E402

# Hosting keyword lexicon. English plus common equivalents in German, French,
# Spanish, Portuguese, Russian, Dutch, Italian, Polish, Turkish, Chinese, Japanese.
HOSTING_KEYWORDS = [
    # English
    "web hosting", "cloud hosting", "vps", "vps hosting", "dedicated server", "dedicated servers",
    "server hosting", "cloud server", "cloud servers", "colocation", "colo", "data center",
    "data centre", "datacenter", "cloud infrastructure", "infrastructure as a service", "iaas",
    "platform as a service", "paas", "bare metal", "bare-metal", "cloud computing", "cloud provider",
    "compute instances", "virtual private server", "virtual private servers", "managed hosting",
    "wordpress hosting", "reseller hosting", "shared hosting", "domain registration", "cdn",
    "content delivery network", "ddos protection", "anti-ddos", "ip transit", "server rental",
    "rent a server", "rent servers", "deploy servers", "deploy your app", "scalable infrastructure",
    "object storage", "kubernetes", "load balancer", "serverless", "cloud vps", "kvm vps",
    "game server hosting", "hosting plans", "hosting provider", "hosting services",
    # German
    "webhosting", "server mieten", "server hosting", "rechenzentrum", "cloud server",
    # French
    "hébergement web", "hebergement web", "serveur dédié", "serveur dedie", "hébergement",
    # Spanish / Portuguese
    "alojamiento web", "servidor dedicado", "servidores dedicados", "hospedagem de sites",
    "servidor vps", "alojamiento", "hospedagem",
    # Italian / Dutch / Polish / Turkish
    "hosting web", "server dedicati", "webhosting", "serwer dedykowany", "sunucu kiralama",
    # Russian
    "хостинг", "выделенный сервер", "аренда сервера", "облачный сервер",
    # CJK
    "虚拟主机", "云服务器", "服务器租用", "ホスティング", "専用サーバー", "クラウドサーバー",
]

# Strong single phrases that alone indicate a hosting provider.
STRONG_PHRASES = {
    "web hosting", "cloud hosting", "vps hosting", "dedicated server", "dedicated servers",
    "server hosting", "cloud server", "cloud servers", "colocation", "data center", "data centre",
    "datacenter", "infrastructure as a service", "iaas", "platform as a service", "bare metal",
    "cloud computing", "virtual private server", "virtual private servers", "managed hosting",
    "reseller hosting", "shared hosting", "hosting plans", "hosting provider", "hosting services",
    "webhosting", "server mieten", "rechenzentrum", "hébergement web", "hebergement web",
    "serveur dédié", "serveur dedie", "alojamiento web", "servidor dedicado", "hospedagem de sites",
    "хостинг", "虚拟主机", "云服务器", "ホスティング",
}

BLOCK_TAGS = re.compile(r"<(script|style|noscript|svg|template)[^>]*>.*?</\1>", re.I | re.S)
TAG_RE = re.compile(r"<[^>]+>")
WS_RE = re.compile(r"\s+")

# Phrases that mean the site is NOT a hosting provider even if a keyword hits
# (e.g. a cloud-security vendor writing about "cloud servers").
NEGATIVE_PHRASES = {
    "cloud security", "security platform", "cybersecurity", "cyber security", "threat intelligence",
    "managed detection", "penetration testing", "digital agency", "marketing agency",
    "web design agency", "law firm", "law office", "attorney", "consulting firm",
    "how to choose", "what is a vps", "comparison of", "best vps", "review of",
}


def extract_text(raw_html: str, max_chars: int = 400_000) -> str:
    s = raw_html[:max_chars]
    s = BLOCK_TAGS.sub(" ", s)
    s = TAG_RE.sub(" ", s)
    s = html.unescape(s)
    return WS_RE.sub(" ", s).strip()


def classify_text(text: str) -> dict:
    """Score a website text for hosting-provider evidence.

    Returns {"is_hosting": bool, "score": float, "hits": [...], "review": bool}.
    """
    t = " " + text.lower() + " "
    t = WS_RE.sub(" ", t)
    hits = []
    score = 0.0
    for kw in HOSTING_KEYWORDS:
        # CJK/Russian keywords do not use word boundaries
        if re.search(r"[^\x00-\x7f]", kw):
            n = t.count(kw)
        else:
            n = len(re.findall(r"(?<![a-z0-9])" + re.escape(kw) + r"(?![a-z0-9])", t))
        if n:
            weight = 2.0 if kw in STRONG_PHRASES else 1.0
            # repeated hits saturate: the page is a hosting site or it isn't
            score += weight * min(n, 3)
            hits.append((kw, n))
    neg = [p for p in NEGATIVE_PHRASES if p in t]
    # Strong hosting vocabulary on a page that is about something else → review
    if neg and score < 12:
        return {"is_hosting": False, "score": score, "hits": hits, "negatives": neg, "review": True}
    if score >= 4.0:
        return {"is_hosting": True, "score": score, "hits": hits, "negatives": neg, "review": False}
    if score >= 1.0:
        return {"is_hosting": False, "score": score, "hits": hits, "negatives": neg, "review": True}
    return {"is_hosting": False, "score": score, "hits": hits, "negatives": neg, "review": False}


def crawl_html(url: str, timeout: int = 12, max_bytes: int = 600_000) -> tuple[str | None, str]:
    """Fetch an organisation website. Returns (html, error)."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={
        "User-Agent": UA, "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.8",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            ctype = resp.headers.get("Content-Type", "")
            if "html" not in ctype and "text" not in ctype:
                return None, f"not_html:{ctype[:40]}"
            data = resp.read(max_bytes)
            charset = resp.headers.get_content_charset() or "utf-8"
            return data.decode(charset, "replace"), ""
    except urllib.error.HTTPError as exc:
        return None, f"http_{exc.code}"
    except Exception as exc:  # noqa: BLE001 - URLError, timeout, SSL, IncompleteRead, ...
        return None, type(exc).__name__


def is_crawl_successful(result) -> bool:
    return bool(result and result[0])


# Optional automatic translation hook. The blog suggests translating non-English
# sites automatically; no translation service key is required for the lexicon
# (it is multi-lingual), so this is a hook for a caller-supplied translator.
def detect_language_simple(text: str) -> str:
    sample = text[:4000]
    if not sample:
        return "unknown"
    non_ascii = sum(1 for c in sample if ord(c) > 127)
    if re.search(r"[\u4e00-\u9fff]", sample):
        return "zh"
    if re.search(r"[\u3040-\u30ff]", sample):
        return "ja"
    if re.search(r"[\u0400-\u04ff]", sample):
        return "ru"
    return "other" if non_ascii > len(sample) * 0.05 else "en"
