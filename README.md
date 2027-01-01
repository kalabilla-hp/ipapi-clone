# ipapi-clone

An open reimplementation of the [ipapi.is](https://ipapi.is) IP intelligence platform, built to run on
GitHub Actions (no residential connection is ever used for crawling: every crawl and lookup runs on
GitHub-hosted runners).

It implements, post by post, the methods published on the ipapi.is blog and on the author's blog
[incolumitas.com](https://incolumitas.com):

| Area | Implementation | Blog post |
|---|---|---|
| WHOIS bulk ingestion (RIPE/APNIC/AFRINIC/LACNIC/ARIN) | `pipelines/whois_bulk.py` | Scraping the complete IPv4 WHOIS Address Space |
| WHOIS gap scraper (RDAP, blacklist, uncovered space) | `pipelines/whois_scraper.py`, `pipelines/rdap.py` | Scraping the complete IPv4 WHOIS Address Space |
| BGP → ASN mapping | `pipelines/bgp.py` | incolumitas: How to find the ASN for any IP Address? |
| Published cloud ranges | `pipelines/cloud_ranges.py` | incolumitas: How to find out if an IP address belongs to a Hosting / Cloud Provider? |
| Hosting provider detection algorithm (6 steps) | `pipelines/hosting_detect.py`, `pipelines/textclass.py` | An Algorithm to Detect Hosting Providers and their IP Ranges |
| Full RDAP enumeration of ARIN/LACNIC/AFRINIC | `pipelines/rdap_enumerate.py` | Scraping the complete IPv4 WHOIS Address Space; WHOIS accuracy benchmark |
| Geofeed + WHOIS-city geolocation | `pipelines/geo_enrich.py` | IP Geolocation Accuracy Benchmark; Crawling the Complete IPv4 Reverse DNS Space |
| IPv4 reverse DNS crawler (Go, 20 shards, 800 concurrency, 8 statuses, FCrDNS) | `cmd/rdnscrawl`, `internal/dnsq`, `internal/bogon` | Crawling the Complete IPv4 Reverse DNS Space; Enrich IP Data with Reverse DNS Lookups |
| `.rdnsz` format (delta varints, 4 IP templates, 64K zstd blocks) | `internal/rdnsz`, `tools/rdnsz_query.js`, `pipelines/rdnsz.py` | Crawling the Complete IPv4 Reverse DNS Space |
| Incremental update pass + merge with grace policy | `cmd/rdnscrawl -targets`, `cmd/rdnsmerge` | Update: Second IPv4 Reverse DNS Crawl |
| rDNS classification, /24 verdicts, WHOIS self-audit | `pipelines/rdns_classify.py` | Crawling the Complete IPv4 Reverse DNS Space |
| VPN/Tor rDNS purity learner | `pipelines/vpn_tor.py` | Crawling the Complete IPv4 Reverse DNS Space; Systematically detecting VPN Services |
| rDNS geolocation convention mining + gates + weights | `pipelines/geo_mine.py` | Crawling the Complete IPv4 Reverse DNS Space |
| VPN exit node enumerator (NordVPN/ExpressVPN) + provider ground truth | `pipelines/vpn_enumerate.py`, `pipelines/vpn_tor.py` | Systematically detecting VPN Services |
| Abuser score (company/ASN, 5 labels) | `pipelines/abuser_score.py` | Introducing the Abuser Score |
| Geolocation accuracy benchmark (18 providers, 7-step funnel) | `pipelines/geo_benchmark.py`, `web/geo-study.js` | IP Geolocation Accuracy Benchmark; On IP Geolocation Accuracy |
| Signup bot attack analysis | `pipelines/signup_analysis.py` | Two Bot Attacks on Our Signup |
| Browser bot detection / proxy tests | `web/botdetect.js`, `web/proxy-tests.js` | incolumitas: The Machine Behind the Browser, 7 ways to detect proxies, Browser Red Pills, ... |
| Malicious-traffic filtering examples | `examples/filter_malicious_traffic.{js,py}` | How to Filter Malicious Traffic with ipapi.is |
| API server (ipapi.is-compatible schema) | `cmd/ipapi/main.go` | ipapi.is Developers documentation |

The complete post-by-post mapping, including honest notes on scale and on what cannot run on GitHub-hosted
runners, is in **[docs/AUDIT.md](docs/AUDIT.md)** (generated from `pipelines/audit_map.py`).

## Workflows

| Workflow | Schedule | What it does |
|---|---|---|
| `ci.yml` | push / PR | Go vet+build+tests, Python unit tests, signup analysis, benchmark demo, site build, JS syntax check, API smoke test |
| `rdap-enumerate.yml` | monthly (1st, 04:37 UTC) | Enumerates all ARIN/LACNIC/AFRINIC IPv4 networks via RDAP (incl. ARIN customer delegation probes), merges into `data/rdap_whois.jsonl.gz` |
| `data-build.yml` | daily 03:17 UTC | RIR WHOIS dumps + RDAP snapshot ingestion, BGP, cloud ranges, crawlers, RDAP gap scraper, geofeed + WHOIS-city geolocation, FireHOL abuser feeds, VPN/Tor ground truth, enrich, export, sample DB |
| `hosting-detection.yml` | daily 05:41 UTC | Six-step hosting detection algorithm on the top domain list |
| `rdns.yml` | weekly Sun 02:11 UTC | 20-shard rDNS crawl matrix, zone probe, incremental update + merge, classification / purity / geo mining, commit |
| `enrich.yml` | daily 06:29 UTC | VPN/Tor, abuser feeds, signup analysis, geolocation benchmark demo, site build |
| `pages.yml` | push to main | Deploy the static site to GitHub Pages |

## Quickstart

```bash
# 1. Build a small local database (no network needed for this snippet)
python3 pipelines/geo_meta.py
python3 pipelines/build_db.py --db data/ipdb.sqlite --skip-enrich

# 2. Run the API server (auto-decompresses data/ipdb.sqlite.gz when present)
go run ./cmd/ipapi -db data/ipdb.sqlite.gz -keys devkey
curl "http://127.0.0.1:3899/?q=8.8.8.8&key=devkey"
curl "http://127.0.0.1:3899/?q=AS15169&key=devkey"
curl "http://127.0.0.1:3899/?q=8.8.8.8"              # keyless short response
curl -X POST "http://127.0.0.1:3899/" -H "Authorization: Bearer devkey" \
     -H "Content-Type: application/json" -d '{"ips":["8.8.8.8","AS15169"]}'

# 3. Crawl a small IPv4 slice and inspect it
go run ./cmd/rdnscrawl -start 1.1.1.0 -end 1.1.1.255 -shards 1 -resolvers 1.1.1.1:53 -out /tmp/t.rdnsz -stats /tmp/t.json
python3 pipelines/rdnsz.py /tmp/t.rdnsz --dump

# 4. Run tests
go test ./...
python3 -m unittest tests/test_pipelines.py -v
```

## Repository layout

```
cmd/rdnscrawl/      Go IPv4 reverse-DNS crawler (sharding, statuses, FCrDNS, zone probe)
cmd/rdnsmerge/      Go baseline+update merge with grace policy and churn statistics
cmd/ipapi/          Go HTTP API server (ipapi.is-compatible schema)
internal/rdnsz/     .rdnsz encoder/decoder (delta varint, IP templates, 64K zstd blocks)
internal/dnsq/      minimal DNS client returning exact RCODE + NOERROR-empty + SOA/NS probes
internal/bogon/     IANA special-purpose ranges; 3,702,258,432 routable IPv4 addresses
pipelines/          Python data pipelines (standard library + zstandard)
web/                client-side bot detection, proxy tests, geolocation study collector
examples/           malicious-traffic filtering examples from the ipapi.is tutorial
tools/rdnsz_query.js  zero-dependency Node reader for .rdnsz files
tests/              Python unit tests
data/               generated datasets, country metadata, sample DB (data/ipdb.sqlite.gz)
site/               generated static site (built in CI, deployed to GitHub Pages)
.github/workflows/  CI, data build, hosting detection, rDNS crawl, enrichment, Pages
docs/AUDIT.md       post-by-post audit map
```

## Honest scope notes

- **Full 3.7B rDNS sweep.** The crawler is the production design (20 shards by `ip % 20`, local unbound,
  800 in-flight lookups, 2 s / 1 retry baseline, 5 s / 3 attempts update). GitHub-hosted runners have a 6-hour
  job limit, so `rdns.yml` runs bounded slices per run (`-max-seconds`, `-start/-end`); the same binary with
  `-max-seconds 0` on a 20-runner fleet performs the complete sweep. The pipeline, format and merge logic are
  identical; only the per-run time budget differs.
- **WHOIS gap scraping** is rate-limited by the RIRs (~20k lookups/day in the post); the workflow runs
  scheduled budgeted batches and reports coverage progress.
- **VPN exit node enumeration** needs paid NordVPN/ExpressVPN plans and their CLIs, which GitHub-hosted runners
  do not have. `vpn_enumerate.py` is the production enumerator; the scheduled workflow ingests provider-published
  server lists (Mullvad, NordVPN public APIs) and the Tor consensus as confirmed ground truth.
- **Visitor GPS data** (geolocation studies, signup attack logs) is not available to this repository. The
  harnesses are fully implemented and tested; CI runs them on clearly-labelled synthetic demonstration data.
- **Cloudflare Radar top domains** sits behind a bot challenge and its API needs a token; the pipeline merges
  Tranco + Cisco Umbrella + Majestic Million (mean normalised rank) as the top-domain list, and uses Radar
  instead when `RADAR_TOP_DOMAINS_URL` is configured. The source used is recorded in `meta.hosting_top1m_source`.
