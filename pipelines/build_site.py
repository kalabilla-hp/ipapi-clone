#!/usr/bin/env python3
"""Generate the static GitHub Pages site from the pipeline outputs.

Pages:
  site/index.html       overview + live dataset statistics
  site/api.html         API documentation (matching api.ipapi.is semantics)
  site/datasets.html    hosting providers, VPN exits, abusive networks,
                        rDNS classification, purity learner, geo mining,
                        geolocation benchmark, signup attack analysis
  site/audit.html       every blog post -> implementation -> workflow
  site/blog/<slug>.html one page per audited blog post
  site/data/*           JSON/TSV exports copied for direct download
"""
from __future__ import annotations

import html
import json
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import DATA, ROOT, log  # noqa: E402
from audit_map import INCOLUMITAS_POSTS, IPAPI_POSTS  # noqa: E402

OUT = DATA / "out"
SITE = ROOT / "site"

CSS = """
:root{--bg:#0f1419;--panel:#171e26;--ink:#e6edf3;--muted:#8b98a5;--accent:#3fb950;--line:#2a333d}
*{box-sizing:border-box}body{margin:0;font:15px/1.6 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink)}
header{background:#0b1016;border-bottom:1px solid var(--line);padding:14px 24px;display:flex;gap:22px;align-items:center;flex-wrap:wrap}
header a{color:var(--ink);text-decoration:none;font-weight:600}header a.brand{color:var(--accent);font-size:18px}
header nav{display:flex;gap:16px;flex-wrap:wrap}header nav a{color:var(--muted);font-weight:500}
main{max-width:1080px;margin:0 auto;padding:28px 20px 80px}
h1{font-size:28px;margin:0 0 8px}h2{margin-top:34px;border-bottom:1px solid var(--line);padding-bottom:6px}
a{color:#58a6ff}code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#0b1016;border-radius:6px}
code{padding:1px 5px}pre{padding:14px;overflow:auto;border:1px solid var(--line)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px;margin:18px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px}
.card .n{font-size:24px;font-weight:700;color:var(--accent)}.card .l{color:var(--muted);font-size:13px}
table{border-collapse:collapse;width:100%;margin:12px 0;font-size:14px}
th,td{border:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
th{background:#111820}.muted{color:var(--muted)}.tag{display:inline-block;background:#1f6feb33;color:#79c0ff;border-radius:999px;padding:1px 9px;font-size:12px;margin-right:6px}
.note{background:#1f2a1f;border-left:3px solid var(--accent);padding:10px 14px;border-radius:4px;margin:12px 0}
"""


def esc(s):
    return html.escape(str(s if s is not None else ""))


def load_json(name, default=None):
    p = OUT / name
    if p.exists():
        try:
            return json.loads(p.read_text())
        except Exception:  # noqa: BLE001
            return default
    return default


def page(title, body, active=""):
    nav = [("index.html", "Overview"), ("datasets.html", "Datasets"), ("api.html", "API"),
           ("audit.html", "Audit map")]
    links = "".join(f'<a href="{href}">{esc(label)}</a>' for href, label in nav)
    return f"""<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>{esc(title)} · ipapi-clone</title><style>{CSS}</style></head><body>
<header><a class=brand href="index.html">ipapi-clone</a><nav>{links}</nav></header>
<main>{body}</main></body></html>"""


def build_index():
    stats = load_json("stats.json", {})
    rdns = load_json("rdns_classification.json", {})
    geo = load_json("geoStudy/results.json", {})
    cards = [
        ("WHOIS networks", f"{stats.get('whois_v4', 0):,}"),
        ("Organisations named", f"{stats.get('whois_v4_named', 0):,}"),
        ("ASNs", f"{stats.get('asn', 0):,}"),
        ("BGP prefixes", f"{stats.get('bgp_v4_prefixes', 0):,}"),
        ("Hosting ranges", f"{stats.get('hosting_ranges', 0):,}"),
        ("Cloud ranges", f"{stats.get('cloud_ranges', 0):,}"),
        ("VPN servers", f"{stats.get('vpn_exits', 0):,}"),
        ("Tor relays/exits", f"{stats.get('tor_exits', 0):,}"),
    ]
    card_html = "".join(f'<div class=card><div class=n>{esc(v)}</div><div class=l>{esc(k)}</div></div>' for k, v in cards)
    body = f"""
<h1>ipapi-clone</h1>
<p class=muted>An open reimplementation of the ipapi.is IP intelligence platform, built to run on GitHub Actions.
Every blog post of ipapi.is and the relevant posts of the author's blog incolumitas.com are mapped to code in the
<a href="audit.html">audit map</a>.</p>
<div class=grid>{card_html}</div>
<h2>Pipeline</h2>
<table><tr><th>Stage</th><th>What it does</th><th>Post</th></tr>
<tr><td>WHOIS bulk + scraper</td><td>RIPE/APNIC/AFRINIC/LACNIC dumps, ARIN/LACNIC via RDAP, uncovered-space scraping with blacklist</td><td>Scraping WHOIS data</td></tr>
<tr><td>BGP</td><td>APNIC thyme.apnic.net origin ASNs, ASN names, prefixes</td><td>incolumitas: find the ASN</td></tr>
<tr><td>Cloud ranges</td><td>AWS, GCP, Azure Service Tags, Oracle, Cloudflare published ranges</td><td>incolumitas: hosting provider check</td></tr>
<tr><td>Hosting detection</td><td>top-1M domains → resolve → WHOIS → org website crawl → text classifier</td><td>Detecting hosting providers</td></tr>
<tr><td>rDNS crawl</td><td>Go crawler, 20 shards, 800 concurrency, 8 statuses, FCrDNS, .rdnsz format, incremental merge with grace policy</td><td>Crawling complete IPv4 rDNS; Update</td></tr>
<tr><td>rDNS enrichment</td><td>suffix + guarded keyword classifier, /24 verdicts, WHOIS self-audit, VPN/Tor purity learner, geo convention mining</td><td>Crawling complete IPv4 rDNS</td></tr>
<tr><td>Abuser score</td><td>13 FireHOL feeds, company/ASN ratios, 5 labels</td><td>Introducing the Abuser Score</td></tr>
<tr><td>VPN / Tor</td><td>provider server lists + Tor consensus; enumerator script for paid VPN plans</td><td>Systematically detecting VPN Services</td></tr>
<tr><td>Geolocation benchmark</td><td>18 provider adapters, 7-step cleaning funnel, Wilson intervals, median CI</td><td>IP Geolocation Accuracy Benchmark</td></tr>
<tr><td>API server</td><td>Go server with ipapi.is-compatible response, keyed/keyless, bulk, ASN queries</td><td>Developers docs</td></tr>
</table>
<h2>Latest numbers</h2>
<div class=grid>
<div class=card><div class=n>{esc(rdns.get('has_ptr', 0))}</div><div class=l>PTR records in crawled shards</div></div>
<div class=card><div class=n>{esc(rdns.get('classification_coverage_pct', 0))}%</div><div class=l>rDNS classification coverage</div></div>
<div class=card><div class=n>{esc(rdns.get('audit', {}).get('new_24s', 0))}</div><div class=l>new hosting /24s found by rDNS</div></div>
<div class=card><div class=n>{esc(geo.get('providers_evaluated', 0))}</div><div class=l>geo benchmark providers evaluated</div></div>
</div>
<p class=muted>Generated {esc(stats.get('generated_at', ''))}. Raw exports are under <a href="data/stats.json">data/</a>.</p>
"""
    (SITE / "index.html").write_text(page("Overview", body))


def build_datasets():
    hp = load_json("hosting_providers.json", [])
    vpn = load_json("vpn_exit_nodes.json", [])
    rdns = load_json("rdns_classification.json", {})
    purity = load_json("rdns_purity.json", {})
    geo_mine = load_json("rdns_geo_mining.json", {})
    geo_bench = load_json("geoStudy/results.json", {})
    signup = load_json("signup_attack_analysis.json", {})
    abuser = load_json("stats.json", {}).get("meta", {}).get("abuser_stats", {})
    parts = ["<h1>Datasets</h1><p class=muted>Generated by the GitHub Actions pipelines and published as JSON/TSV under <code>site/data/</code>.</p>"]

    parts.append("<h2>Hosting providers</h2>")
    rows = "".join(f"<tr><td>{esc(r['provider'])}</td><td>{esc(r['domain'])}</td><td>{r['ips']:,}</td><td>{r['ranges']:,}</td><td>{esc(', '.join(r['sources']))}</td></tr>" for r in hp[:200])
    parts.append(f"<table><tr><th>Provider</th><th>Domain</th><th>IPs</th><th>Ranges</th><th>Source</th></tr>{rows}</table>")
    parts.append('<p><a href="data/hosting_providers.json">hosting_providers.json</a> · <a href="data/hosting_providers.tsv">hosting_providers.tsv</a></p>')

    parts.append("<h2>Reverse DNS crawl &amp; classification</h2>")
    cats = rdns.get("categories", {})
    cat_rows = "".join(f"<tr><td>{esc(c)}</td><td>{v.get('ips', 0):,}</td><td>{v.get('share_pct', 0)}%</td></tr>" for c, v in cats.items())
    parts.append(f"<p>Records: {rdns.get('total_records', 0):,} · PTR: {rdns.get('has_ptr', 0):,} · classified: {rdns.get('classification_coverage_pct', 0)}% · FCrDNS true: {rdns.get('fcrdns_true', 0):,}</p>")
    parts.append(f"<table><tr><th>Category</th><th>IPs</th><th>Share of classified</th></tr>{cat_rows}</table>")
    audit = rdns.get("audit", {})
    parts.append(f"<p>Self-audit vs WHOIS: {audit.get('hosting_ips', 0):,} hosting IPs from rDNS, {audit.get('covered_by_whois', 0):,} already covered ({rdns.get('audit_covered_pct', 0)}%), {audit.get('new_ips', 0):,} new IPs, {audit.get('new_24s', 0):,} new /24s.</p>")
    tok_rows = "".join(f"<tr><td>{esc(t)}</td><td>{n:,}</td></tr>" for t, n in rdns.get("top_tokens", [])[:20])
    parts.append(f"<table><tr><th>Hostname token</th><th>Hostnames</th></tr>{tok_rows}</table>")
    parts.append("<h3>VPN / Tor purity learner</h3>")
    parts.append(f"<p>Ground truth IPs: {purity.get('ground_truth_ips', 0):,} (VPN {purity.get('ground_truth_vpn', 0):,}, Tor {purity.get('ground_truth_tor', 0):,}). "
                 f"With PTR: {purity.get('gt_with_ptr', 0):,} ({purity.get('gt_ptr_coverage_pct', 0)}%; VPN {purity.get('vpn_gt_ptr_pct', 0)}%, Tor {purity.get('tor_gt_ptr_pct', 0)}%). "
                 f"Candidate patterns: {purity.get('candidate_patterns', 0)}, promoted: {purity.get('promoted_rules', 0)}, rejected: {purity.get('rejected_rules', 0)}, discovered anonymizer IPs: {purity.get('discovered_anonymizer_ips', 0)}.</p>")
    parts.append("<h3>Geolocation convention mining</h3>")
    parts.append(f"<p>Rules promoted: {geo_mine.get('rules_promoted', 0)}, rejected by gates: {geo_mine.get('rules_rejected', 0)}, located IPs: {geo_mine.get('located_ips', 0):,} ({geo_mine.get('located_pct_of_ptr', 0)}% of PTR), network verdicts: {geo_mine.get('network_verdicts', 0):,}, conflicts: {geo_mine.get('conflicts', 0)}. Weights: {esc(json.dumps(geo_mine.get('weights', {})))}</p>")
    parts.append('<p><a href="data/rdns_geo_networks.csv">rdns_geo_networks.csv</a> · <a href="data/rdns_categories.tsv">rdns_categories.tsv</a> · <a href="data/rdns_tokens.tsv">rdns_tokens.tsv</a> · <a href="data/rdns_classification.json">rdns_classification.json</a> · <a href="data/rdns_purity.json">rdns_purity.json</a></p>')

    parts.append("<h2>VPN exit nodes</h2>")
    parts.append(f"<p>{len(vpn):,} records (sample of 20,000 published).</p>")
    vrows = "".join(f"<tr><td>{esc(v.get('ip'))}</td><td>{esc(v.get('service'))}</td><td>{esc(v.get('type'))}</td><td>{esc(v.get('country_code'))}</td><td>{esc(v.get('city'))}</td><td>{esc(v.get('hostname'))}</td></tr>" for v in vpn[:100])
    parts.append(f"<table><tr><th>IP</th><th>Service</th><th>Type</th><th>Country</th><th>City</th><th>Hostname</th></tr>{vrows}</table>")
    parts.append('<p><a href="data/vpn_exit_nodes.json">vpn_exit_nodes.json</a> · <a href="data/tor_exits.json">tor_exits.json</a></p>')

    parts.append("<h2>Abuser score</h2>")
    parts.append(f"<p>Feeds: {abuser.get('total_sources', 13)} · merged abuse intervals: {abuser.get('abuse_intervals', 0):,} · company networks scored: {abuser.get('company_networks', 0):,} · ASNs scored: {abuser.get('asns', 0):,}</p>")
    parts.append('<p><a href="data/most_abusive_networks.tsv">most_abusive_networks.tsv</a> · <a href="data/most_abusive_asn.tsv">most_abusive_asn.tsv</a></p>')
    for fname, title in (("most_abusive_networks.tsv", "Most abusive networks"), ("most_abusive_asn.tsv", "Most abusive ASNs")):
        fp = OUT / fname
        if fp.exists():
            lines = fp.read_text().splitlines()
            if len(lines) > 1:
                head = lines[0].split("\t")
                body = "".join("<tr>" + "".join(f"<td>{esc(c)}</td>" for c in ln.split("\t")) + "</tr>" for ln in lines[1:26])
                parts.append(f"<h3>{esc(title)} (top 25)</h3><table><tr>" + "".join(f"<th>{esc(h)}</th>" for h in head) + f"</tr>{body}</table>")
    hosts = load_json("rdns_sample_hosts.json", {})
    if hosts:
        rows = "".join(f"<tr><td>{esc(ip)}</td><td>{esc(v.get('hostname'))}</td><td>{esc(v.get('category'))}</td><td>{esc(v.get('provider'))}</td><td><code>{esc(v.get('rule'))}</code></td></tr>" for ip, v in list(hosts.items())[:60])
        parts.append(f"<h3>Sample rDNS classifications</h3><table><tr><th>IP</th><th>PTR</th><th>Category</th><th>Provider</th><th>Rule</th></tr>{rows}</table>")

    parts.append("<h2>Geolocation accuracy benchmark</h2>")
    if geo_bench:
        parts.append(f"<p>Study: {esc(geo_bench.get('study'))} · submitted: {geo_bench.get('funnel', {}).get('submitted', 0)} · included: {geo_bench.get('funnel', {}).get('included', 0)} · providers evaluated: {geo_bench.get('providers_evaluated', 0)}/{geo_bench.get('providers_total', 18)}</p>")
        rk = "".join(f"<tr><td>{r['rank']}</td><td>{esc(r['provider'])}</td><td>{r['median_km']}</td><td>{r['within_50km']}</td></tr>" for r in geo_bench.get("ranking", []))
        parts.append(f"<table><tr><th>Rank</th><th>Provider</th><th>Median km</th><th>Within 50 km</th></tr>{rk}</table>")
        parts.append('<p><a href="data/geoStudy/results.json">geoStudy/results.json</a></p>')
    else:
        parts.append("<p class=muted>No benchmark results yet.</p>")

    parts.append("<h2>Signup bot attack analysis</h2>")
    if signup:
        if signup.get("synthetic"):
            parts.append("<div class=note>Demonstration run on a deterministic synthetic dataset; pass a real signup log CSV with <code>signup_analysis.py --csv</code>.</div>")
        parts.append(f"<p>Attempts: {signup.get('attempts', 0):,} · mailboxes: {signup.get('unique_emails', 0):,} · IPs: {signup.get('unique_ips', 0):,} · accounts created: {signup.get('accounts_created', 0)} · attempts from IP used with 2+ mailboxes: {signup.get('share_attempts_multi_mailbox_ip', 0) * 100:.1f}%</p>")
        parts.append('<p><a href="data/signup_attack_analysis.json">signup_attack_analysis.json</a> · <a href="data/signup_attack_report.html">report.html</a></p>')
    (SITE / "datasets.html").write_text(page("Datasets", "".join(parts)))


def build_api():
    body = """
<h1>API</h1>
<p class=muted>The Go server in <code>cmd/ipapi/main.go</code> implements the ipapi.is response schema and semantics.</p>
<pre>go run ./cmd/ipapi -db data/ipdb.sqlite.gz -keys devkey

curl "http://127.0.0.1:3899/?q=104.27.153.120&amp;key=devkey"
curl -H "Authorization: Bearer devkey" "http://127.0.0.1:3899/?q=AS15169"
curl "http://127.0.0.1:3899/?q=8.8.8.8"            # keyless short response
curl -X POST "http://127.0.0.1:3899/" -H "Authorization: Bearer devkey" \\
     -H "Content-Type: application/json" -d '{"ips":["8.8.8.8","1.1.1.1","AS15169"]}'</pre>
<h2>Parameters</h2>
<table><tr><th>Parameter</th><th>Meaning</th></tr>
<tr><td><code>q</code> (aliases <code>query, ip, as, asn</code>)</td><td>IPv4/IPv6 address or AS number (<code>AS15169</code>); omitted = client address</td></tr>
<tr><td><code>key</code> (or <code>Authorization: Bearer</code>, <code>X-API-Key</code>)</td><td>API key; keyless responses are short and limited to 30/IP/day</td></tr>
<tr><td><code>format</code> (<code>json, csv, text, html, toon</code>)</td><td>Output format</td></tr>
<tr><td><code>pretty=1</code></td><td>Indented JSON</td></tr>
<tr><td><code>all_companies=1</code></td><td>Every matching WHOIS network as an array in <code>company</code></td></tr>
<tr><td><code>geoloc_meta=1</code></td><td>Adds <code>location.geofeed</code></td></tr>
<tr><td><code>whois=&lt;ip&gt;</code></td><td>Raw WHOIS record for the address</td></tr></table>
<h2>Response fields</h2>
<p><code>ip, rir, hostname, is_bogon, is_mobile, is_satellite, is_anycast, is_crawler, is_datacenter, is_tor, is_proxy, is_vpn, is_abuser</code>;
<code>datacenter</code> (provider, domain, network, cloud region/service metadata); <code>abuser</code> (source_count, total_sources);
<code>company</code> (name, abuser_score "0.4883 (Very High)", domain, type, network, netname); <code>abuse</code> (name, address, email, phone);
<code>asn</code> (asn, abuser_score, route, descr, country, active, org, domain, abuse, type, created, updated, rir);
<code>vpn</code> (service, url, type, last_seen, exit_node_region, country_code, city_name, latitude, longitude, hostname);
<code>egress_service</code> (type, provider); <code>location</code> (is_eu_member, calling_code, currency_code, continent, country, country_code,
state, city, latitude, longitude, zip, timezone, local_time, local_time_unix, is_dst, utcoffset, accuracy); <code>elapsed_ms</code>.</p>
<h2>Error codes</h2>
<p><code>ERR_INVALID_IP_OR_ASN</code> 400 · <code>ERR_INVALID_JSON_BODY</code> 400 · <code>ERR_BULK_LIMIT_EXCEEDED</code> 400 ·
<code>ERR_FORBIDDEN_INVALID_API_KEY</code> 403 · <code>ERR_FORBIDDEN_API_KEY_REQUIRED</code> 403 · <code>ERR_QUOTA_EXCEEDED</code> 429 ·
<code>ERR_FREE_TIER_EXHAUSTED</code> 429 (with <code>Retry-After</code>) · <code>ERR_INVALID_HTTP_METHOD</code> 405.</p>
<h2>Client-side detection</h2>
<p><a href="botdetect.js">botdetect.js</a> (browser automation signals, CDP probes, timing side channels) ·
<a href="proxy-tests.js">proxy-tests.js</a> (7 proxy detection tests, WebRTC, latency, localhost port scan) ·
<a href="geo-study.js">geo-study.js</a> (Geolocation API study collector).</p>
"""
    (SITE / "api.html").write_text(page("API", body))


def build_audit():
    parts = ["<h1>Audit map</h1><p class=muted>Every blog post of ipapi.is and the relevant posts of incolumitas.com, mapped to code, workflow and honest scope notes. Full markdown: <code>docs/AUDIT.md</code>.</p>"]
    parts.append("<h2>ipapi.is</h2><table><tr><th>Post</th><th>Implementation</th><th>Workflow</th><th>Notes</th></tr>")
    for p in IPAPI_POSTS:
        impl = "<br>".join(f"<code>{esc(i)}</code>" for i in p["implementation"])
        notes = "<ul>" + "".join(f"<li>{esc(n)}</li>" for n in p["notes"]) + "</ul>"
        parts.append(f"<tr><td><a href='blog/{esc(p['slug'])}.html'>{esc(p['title'])}</a><br><span class=muted>{esc(p.get('published', ''))}</span></td>"
                     f"<td>{impl}</td><td><code>{esc(p['workflow'])}</code></td><td>{notes}</td></tr>")
    parts.append("</table><h2>incolumitas.com</h2><table><tr><th>Post</th><th>Implementation</th><th>Workflow</th><th>Notes</th></tr>")
    for p in INCOLUMITAS_POSTS:
        impl = "<br>".join(f"<code>{esc(i)}</code>" for i in p["implementation"])
        notes = "<ul>" + "".join(f"<li>{esc(n)}</li>" for n in p["notes"]) + "</ul>"
        parts.append(f"<tr><td><a href='{esc(p['url'])}'>{esc(p['title'])}</a><br><span class=muted>{esc(p.get('published', ''))}</span></td>"
                     f"<td>{impl}</td><td><code>{esc(p['workflow'])}</code></td><td>{notes}</td></tr>")
    parts.append("</table>")
    (SITE / "audit.html").write_text(page("Audit map", "".join(parts)))


def build_blog_pages():
    blog_dir = SITE / "blog"
    blog_dir.mkdir(parents=True, exist_ok=True)
    for p in IPAPI_POSTS:
        impl = "".join(f"<li><code>{esc(i)}</code></li>" for i in p["implementation"])
        notes = "".join(f"<li>{esc(n)}</li>" for n in p["notes"])
        body = f"""<h1>{esc(p['title'])}</h1>
<p class=muted>Published {esc(p.get('published', 'n/a'))} · <a href="{esc(p['url'])}">original post</a></p>
<h2>What the post does</h2><p>{esc(p['summary'])}</p>
<h2>Implementation</h2><ul>{impl}</ul>
<h2>Workflow</h2><p><code>{esc(p['workflow'])}</code></p>
<h2>Audit notes</h2><ul>{notes}</ul>
<p><a href="../audit.html">← audit map</a></p>"""
        (blog_dir / f"{p['slug']}.html").write_text(page(p["title"], body))


def copy_assets():
    (SITE / "data").mkdir(parents=True, exist_ok=True)
    if OUT.exists():
        for p in OUT.iterdir():
            if p.is_file():
                shutil.copy2(p, SITE / "data" / p.name)
            elif p.name == "geoStudy":
                (SITE / "data" / "geoStudy").mkdir(exist_ok=True)
                for q in p.iterdir():
                    if q.is_file():
                        shutil.copy2(q, SITE / "data" / "geoStudy" / q.name)
    web = ROOT / "web"
    for name in ("botdetect.js", "proxy-tests.js", "geo-study.js"):
        if (web / name).exists():
            shutil.copy2(web / name, SITE / name)
    (SITE / ".nojekyll").write_text("")


def main():
    SITE.mkdir(parents=True, exist_ok=True)
    build_index()
    build_datasets()
    build_api()
    build_audit()
    build_blog_pages()
    copy_assets()
    # also write docs/AUDIT.md
    from audit_map import to_markdown
    docs = ROOT / "docs"
    docs.mkdir(exist_ok=True)
    (docs / "AUDIT.md").write_text(to_markdown())
    log(f"site built: {sum(1 for _ in SITE.rglob('*') if _.is_file())} files")


if __name__ == "__main__":
    main()
