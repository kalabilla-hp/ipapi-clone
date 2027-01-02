"""Structured audit map: every blog post -> implementation -> workflow -> notes.

Used to generate docs/AUDIT.md and the site's audit page, so the claim "every
post is implemented" can be checked post by post.
"""

IPAPI_POSTS = [
    {
        "slug": "detecting-hosting-providers",
        "title": "An Algorithm to Detect Hosting Providers and their IP Ranges",
        "published": "2023-09-13",
        "url": "https://ipapi.is/blog/detecting-hosting-providers.html",
        "summary": "Six-step algorithm: top-1M domains -> DNS resolution -> remove already-known hosting IPs + dedupe -> WHOIS for candidates -> parse org name/domain, filter bad domains, similarity -> crawl website and classify text. ~96,000 ranges / >2000 providers found; false positives must be minimised.",
        "implementation": [
            "pipelines/hosting_detect.py (step1_domains, step2_resolve, step3_clean, step4_whois, step5_url_candidates, step6_crawl_classify)",
            "pipelines/textclass.py (hosting keyword lexicon, weak-score human review list, negative phrases)",
            "pipelines/common.py (is_bad_domain, domain_similarity, pick_org_domain)",
            "pipelines/rdap.py (WHOIS step for ARIN/LACNIC and any candidate)",
            "pipelines/build_db.py (promotes org WHOIS networks into hosting_ranges)",
        ],
        "workflow": ".github/workflows/hosting-detection.yml",
        "notes": [
            "Step 1 uses the Cloudflare Radar API when a CLOUDFLARE_API_TOKEN secret with the 'Radar Read' permission is configured (RANKING_BUCKET dataset = top 20,000 domains, placed first); otherwise it merges Tranco + Cisco Umbrella + Majestic Million by mean normalised rank. The source used is recorded in meta hosting_top1m_source.",
            "Step 2 resolves in parallel (64 workers by default); step 4 uses RDAP with a configurable budget because WHOIS servers rate-limit (~20k/day per the post). Actions runs a bounded batch per scheduled run; state is appended to data/work/*.jsonl and resumed.",
            "Step 5 falls back to org-name search only when a SEARCH_API key is configured; otherwise it aborts as the post's limitations section prescribes ('name cannot be found -> abort').",
            "Step 6 auto-promotes only confident hosting scores; indecisive scores go to data/out/hosting_review.tsv for human verification, exactly as the post requires.",
            "CI runs a small end-to-end sample; a full run is a long-running scheduled job with no code change.",
        ],
    },
    {
        "slug": "scraping-whois-ipv4-space",
        "title": "Scraping the complete IPv4 WHOIS Address Space",
        "published": "2023-10-03",
        "url": "https://ipapi.is/blog/scraping-whois-ipv4-space.html",
        "summary": "WHOIS is the base data source; RIR bulk dumps are incomplete (ARIN publishes none), so the uncovered IPv4 space is scraped network by network: load fresh records (<4 weeks), build the covered network table, find uncovered ranges excluding reserved space, random IP in range -> WHOIS -> store + cover the returned network, failures blacklisted, repeat.",
        "implementation": [
            "pipelines/whois_bulk.py (RIPE/APNIC/AFRINIC/LACNIC bulk dumps + ARIN delegated network inventory)",
            "pipelines/whois_scraper.py (Coverage interval table, uncovered range computation, random IP per range, success covers the whole network, failure blacklist, resumable)",
            "pipelines/rdap_enumerate.py + .github/workflows/rdap-enumerate.yml (complete RDAP enumeration of all ARIN/LACNIC/AFRINIC networks, incl. random-IP probes for ARIN customer delegations)",
            "pipelines/rdap.py (IANA RDAP bootstrap + response normaliser)",
        ],
        "workflow": ".github/workflows/data-build.yml",
        "notes": [
            "Records younger than 4 weeks (STALE_SECONDS) count as coverage; records without an organisation name (e.g. LACNIC's bulk dump lacks owners) do not count as covered so RDAP fills them.",
            "Every failed lookup is stored in scrape_blacklist and never retried, as in the post's step 3.",
            "Because the full space is ~5M networks and WHOIS servers rate-limit, the workflow runs scheduled budgeted batches (default 400 lookups per run) and the stats show coverage_pct progress toward 100%.",
        ],
    },
    {
        "slug": "abuser-score",
        "title": "Introducing the Abuser Score",
        "published": "2024-01-30",
        "url": "https://ipapi.is/blog/abuser-score.html",
        "summary": "company.abuser_score = abusive IPs / total IPs in the organisation's network; asn.abuser_score = abusive IPs / total IPs in all IPv4 routes of the ASN. Formatted '0.4883 (Very High)' with bands: Very High >20%, High 3-20%, Elevated 0.85-3%, Low 0.05-0.85%, Very Low <0.05%. Published on Most Abusive Networks / ASNs pages.",
        "implementation": [
            "pipelines/abuser_score.py (ingest_feeds, build_intervals, overlap_total, compute_scores)",
            "pipelines/common.py (label_abuser_score, format_abuser_score)",
            "cmd/ipapi/main.go (company.abuser_score, asn.abuser_score, is_abuser, abuser object)",
        ],
        "workflow": ".github/workflows/enrich.yml",
        "notes": [
            "Abusive IPs come from 13 independent FireHOL blocklist-ipsets feeds; total_sources in the abuser object is the count of tracked feeds and source_count is the number of feeds covering the address.",
            "The post's 'Low' bullet contains an apparent typo ('Between 0.85% and 0.05%'); the implementation uses the non-overlapping band 0.05%-0.85%.",
            "Outputs: data/out/most_abusive_networks.tsv and most_abusive_asn.tsv (top 500), rendered on the site.",
        ],
    },
    {
        "slug": "systematic-vpn-detection",
        "title": "Systematically detecting VPN Services",
        "published": "2024-04-09",
        "url": "https://ipapi.is/blog/systematic-vpn-detection.html",
        "summary": "Rates four VPN detection methods (exit node enumeration, deep packet inspection, ML flow analysis, JavaScript side channels). Only exit node enumeration gives high accuracy without traffic visibility: buy a plan, connect to every region, record the exit IP, repeat periodically.",
        "implementation": [
            "pipelines/vpn_enumerate.py (NordVPN + ExpressVPN region lists from the post, connect -> query public IP -> store [ip, timestamp] -> disconnect, cron-friendly JSON state)",
            "pipelines/vpn_tor.py (ingest_mullvad, ingest_nordvpn: provider-published server lists as confirmed ground truth; ingest_import_csv for enumerator output; API vpn object)",
            "web/proxy-tests.js (the JavaScript-based methods: WebRTC, latency, port scan, timezone)",
        ],
        "workflow": ".github/workflows/enrich.yml",
        "notes": [
            "GitHub Actions runners cannot install the NordVPN/ExpressVPN clients or hold paid subscriptions, so the scheduled workflow ingests provider-published server lists (Mullvad, NordVPN, PIA, Windscribe, Surfshark public APIs) plus the Tor consensus as confirmed VPN ground truth; vpn_enumerate.py is the production enumerator for a host with subscriptions and its JSON output imports directly (vpn_tor.py --import-json).",
            "Methods 2-4 are analysed in docs and their client-side parts are implemented in web/proxy-tests.js; DPI and flow-ML need live traffic visibility and are out of scope for an offline pipeline (as the post itself concludes).",
        ],
    },
    {
        "slug": "using-reverse-dns-data",
        "title": "Enrich IP Data with Reverse DNS Lookups",
        "published": "2023-11-19",
        "url": "https://ipapi.is/blog/using-reverse-dns-data.html",
        "summary": "Feasibility study: 3.7B routable IPv4, ~34.9% have PTR records; ~12% of PTR records contain geolocation hints (city or airport code); connection types (ADSL, DSL, BROADBAND, CATV) appear in hostnames (~10% coverage); demo NodeJS run of 1M lookups: 112 rDNS/s per server, 35% resolved, no blocking from 8.8.8.8.",
        "implementation": [
            "cmd/rdnscrawl/main.go + internal/dnsq (production crawler; the 2023 demo script's logic is the direct ancestor)",
            "pipelines/rdns_classify.py (connection signals dynamic/static/datacenter/residential from hostname tokens)",
            "pipelines/geo_mine.py (city and IATA airport code hints from PTR hostnames)",
            "tools/rdnsz_query.js + pipelines/rdnsz.py (readers for the crawl output)",
        ],
        "workflow": ".github/workflows/rdns.yml",
        "notes": [
            "The 2023 study's BOGON list is used verbatim in pipelines/common.py (BOGON_V4) and internal/bogon/bogon.go; the resulting routable count is 3,702,258,432 addresses, matching the 2026 crawl post.",
            "The workflow's stats report PTR coverage and FCrDNS rate on the crawled slice; the single-node throughput is printed by rdnscrawl (lookups_per_sec).",
        ],
    },
    {
        "slug": "crawling-the-complete-ipv4-reverse-dns-space",
        "title": "Crawling the Complete IPv4 Reverse DNS Space",
        "published": "2026-07-18",
        "url": "https://ipapi.is/blog/crawling-the-complete-ipv4-reverse-dns-space.html",
        "summary": "Production monthly crawl of all 3,702,258,432 routable IPv4 addresses: 20 cloud nodes, local unbound, sharding ip % 20, 800 in-flight lookups per node, 2s timeout / 1 retry, 8 DNS statuses recorded per address, FCrDNS, .rdnsz format (delta varint IPs, IP templating for 4 decorations, 64K-record zstd blocks, ~1 GB). Processing: curated provider suffixes (authoritative) + guarded keyword rules; categories; /24 aggregation; self-audit vs WHOIS (93.8% already covered, 8.2M new IPs, 47,721 new /24s); purity-learned VPN/Tor rules; geolocation convention mining with 4 validation gates, weights 0.25-0.60, corroborate-never-override; IPv6 tree-walk feasibility.",
        "implementation": [
            "cmd/rdnscrawl/main.go (sharding ip % shards, 800 concurrency, timeout/retries, statuses, FCrDNS, reorder buffer, stats, zone-probe mode)",
            "internal/rdnsz/rdnsz.go + rdnsz_test.go (format, 4 templates, zstd 64K blocks, streaming reader)",
            "internal/dnsq/dnsq.go (raw DNS client: exact RCODE + NOERROR-empty distinction, PTR, A, SOA/NS zone probe)",
            "internal/bogon/bogon.go (3,702,258,432 routable addresses)",
            "pipelines/rdns_classify.py (two-layer classifier, guards, categories, connection signals, /24 verdicts, self-audit, token/suffix/provider histograms)",
            "pipelines/vpn_tor.py (learn_purity: confirmed VPN/Tor PTR patterns, purity score, promote >=0.9, reject shared hosting ~0.04, discover unseen anonymizer IPs)",
            "pipelines/geo_mine.py (8 rule types, 4 validation gates, weights 0.25-0.60, conflict flags, corroborate-never-override merge)",
            "cmd/rdnsmerge/main.go (deterministic merge, grace policy, churn/recovery stats)",
            "tools/rdnsz_query.js (bundled reader tool)",
        ],
        "workflow": ".github/workflows/rdns.yml",
        "notes": [
            "Full 3.7B sweep needs ~20 runners x 3 days; GitHub-hosted runners have a 6h job limit, so rdns.yml runs a 20-way sharded matrix over bounded slices per run (-max-seconds / -limit) and can be scaled by running the same command with -max-seconds 0 on the full fleet. The crawler's design and flags are identical to the production design; only the time budget is capped per workflow run.",
            "The self-audit, purity learner and geo miner run on the crawled shards produced by the workflow and write data/out/rdns_*.json + TSVs.",
            "The post mentions 'eight DNS statuses' while its table lists six; the format records eight: has_ptr, nxdomain, timeout, servfail, noerror_empty, net_error, refused, other.",
            "Bounded Actions runs use -stride N to sample evenly across the whole IPv4 space instead of only the start of the address space; the production full sweep uses -stride 1.",
            "IPv6: the post describes why a linear sweep is impossible and the ip6.arpa NXDOMAIN tree-walk + dual-stack bridging approach; the API returns is_bogon/location null for IPv6, and the tree-walk is documented as roadmap (not shipped in the post either: 'What We Have Not Built Yet').",
        ],
    },
    {
        "slug": "update-second-ipv4-reverse-dns-crawl",
        "title": "Update: Second IPv4 Reverse DNS Crawl",
        "published": "2026-08-02",
        "url": "https://ipapi.is/blog/update-second-ipv4-reverse-dns-crawl.html",
        "summary": "Incremental update pass: re-query only has_ptr + timeout + servfail (47.2% of space), skip nxdomain/noerror_empty. Update tuning: 5s timeout, 3 attempts, same 800 concurrency and ip % 20 sharding. Reports timeout recovery, churn on valid PTR set, FCrDNS stability, merge semantics (newer wins, grace policy keeps known-good PTR on transient failure, authoritative negatives remove, dedupe first-wins), and next steps (adaptive TTLs, zone-aware probing, master state DB, IPv6).",
        "implementation": [
            "cmd/rdnscrawl/main.go -targets <previous.rdnsz> (selects only has_ptr/timeout/servfail; -timeout 5s -retries 2 gives 3 attempts; 800 concurrency; same sharding; -zone-probe implements SOA/NS per /24)",
            "cmd/rdnsmerge/main.go (newer-wins merge, grace policy, dedupe first-wins, churn table, timeout recovery table, servfail recovery table, FCrDNS/status distributions)",
            "internal/dnsq/dnsq.go (ZoneProbe: single SOA/NS query per /24)",
        ],
        "workflow": ".github/workflows/rdns.yml (job update-and-merge)",
        "notes": [
            "The workflow runs baseline shards, then an update pass against them with the update tuning, then rdnsmerge, and uploads the merged shards plus stats JSON (churn, timeout_to_status, grace_preserved, recovered_hostnames).",
            "Zone-aware probing is implemented as `rdnscrawl -zone-probe` and writes per-/24 delegation JSONL.",
            "Adaptive TTLs and the master state DB are listed by the post under 'What Is Next' (not built there either); per-IP first_seen/last_seen columns exist in the rdns table.",
        ],
    },
    {
        "slug": "ip-geolocation-accuracy",
        "title": "On IP Geolocation Accuracy: A Comparative Study",
        "published": "2026-01-22",
        "url": "https://ipapi.is/blog/ip-geolocation-accuracy.html",
        "summary": "First study (10 providers, Jan-Jun 2026): browser Geolocation API ground truth, drop accuracy >1000 m, exclude datacenter/VPN/proxy/Tor/abuser/satellite/crawler IPs, spur.us residential-proxy check, cross-provider 70% country consensus mismatch -> suspected residential proxy; metrics: haversine distance, <=50 km and <=10 km accuracy, country accuracy, P75/P90.",
        "implementation": [
            "pipelines/geo_benchmark.py --study first (accuracy limit 1000 m, ipapi.is-flags filter, residential-proxy suspicion flag, 70% consensus country filter, all-providers-wrong-country-1000km flag)",
            "web/geo-study.js (browser Geolocation API collection with consent, accuracy filtering)",
        ],
        "workflow": ".github/workflows/geo-benchmark.yml",
        "notes": [
            "The study's GPS data comes from website visitors; this repository cannot collect visitor GPS. The pipeline and its filters are fully implemented and unit-tested; geo-benchmark.yml runs the first-study filter over a synthetic demonstration sample and records that fact in the results.",
        ],
    },
    {
        "slug": "ip-geolocation-accuracy-benchmark",
        "title": "IP Geolocation Accuracy Benchmark: 18 Providers Against GPS Ground Truth",
        "published": "2026-10-01",
        "url": "https://ipapi.is/blog/ip-geolocation-accuracy-benchmark.html",
        "summary": "Live benchmark, 18 providers, synchronized lookups, 7-step cleaning funnel (human/bot+challenge+no-CDP; accuracy <=500 m; not spoofed: not DevTools presets, >3 decimals, clock tz within 3.5h of solar time; no known anonymizer: <2 other providers flag; no hidden tunnel: >=8 answers, 2/3 wrong country + median >300 km; held-out networks; first of household/device; 3/address/day and 500/day caps). Metrics: median with distribution-free 95% CI, P75/P90, shares within 10/25/50/100 km with Wilson intervals, country accuracy, missing position = infinite, failed lookups excluded per provider, <10 answers not evaluated. Privacy: rounded position ~100 m to OSM geocoder; aggregated JSON at /app/geoStudy/results.",
        "implementation": [
            "pipelines/geo_benchmark.py (clean_samples funnel, compute_metrics, median_ci, wilson_interval, 18 provider adapters, parse_provider_answer, run_study -> data/out/geoStudy/results.json)",
            "web/geo-study.js (30s watch, stop at 50 m / 5 fixes / 8s after first, keep most accurate, drop >500 m, UTC offset, connection type, device fingerprint, challenge token, bot detector verdict)",
            "web/botdetect.js (the 'Human' check)",
        ],
        "workflow": ".github/workflows/geo-benchmark.yml",
        "notes": [
            "Free provider endpoints (ip-api.com, ipwho.is, freeipapi.com, db-ip.com, ipapi.is) run without keys; keyed providers activate via repository secrets/variables (IPINFO_TOKEN, IPDATA_KEY, ...). Missing keys are reported as not configured, not as failures.",
            "The 7 cleaning checks, thresholds and metric definitions match the post; tests in tests/test_pipelines.py cover the funnel order, spoof checks, Wilson and median CI, and infinite-distance handling.",
            "As with the first study, live GPS samples require the public website; CI runs the harness on a labelled synthetic demonstration sample and also performs real synchronized lookups for free providers when a sample IP list is supplied.",
        ],
    },
    {
        "slug": "signup-bot-attacks-2026",
        "title": "Two Bot Attacks on Our Signup: 29,033 Attempts from 7,857 Outlook and Hotmail Addresses",
        "published": "2026-10-28",
        "url": "https://ipapi.is/blog/signup-bot-attacks-2026.html",
        "summary": "Incident analysis of 29,033 signup attempts: attribution by browser alone (Chrome 146/CDP config, then Camoufox), per-attack summary, IP-reuse distribution (mailboxes per IP buckets), mailbox reuse across IPs, same mailbox/same IP rarity, accounts created (94), published CSV of every attempt, residential-proxy nature of the IPs, country/ASN distribution.",
        "implementation": [
            "pipelines/signup_analysis.py (analyze: all summary tables and distributions; generate_demo_csv; HTML report)",
            "web/botdetect.js (browser/CDP/Camoufox-era signals that decide attack attribution and signup protection)",
        ],
        "workflow": ".github/workflows/ci.yml (runs the analysis on the synthetic demo dataset; a real log CSV is passed with --csv)",
        "notes": [
            "The post publishes real signup logs; those private logs are not in this repository. The analysis pipeline is implemented and runs in CI on a deterministic synthetic dataset clearly marked synthetic=true; the report structure matches the post's tables.",
        ],
    },
    {
        "slug": "filter-malicious-traffic-with-ipapi-is",
        "title": "How to Filter Malicious Traffic with ipapi.is",
        "published": "2024-01-07",
        "url": "https://ipapi.is/blog/filter-malicious-traffic-with-ipapi-is.html",
        "summary": "Tutorial: graduated countermeasures (block > block critical > SMS > CAPTCHA > throttle); examples using is_datacenter, is_tor/is_abuser, country geolocation, is_proxy/is_vpn.",
        "implementation": [
            "examples/filter_malicious_traffic.js (all four examples + Express policy middleware)",
            "examples/filter_malicious_traffic.py (Python ports + policy_for)",
            "cmd/ipapi/main.go (the flags the examples rely on)",
        ],
        "workflow": ".github/workflows/ci.yml",
        "notes": ["Runs against the local ipapi-clone API server; the tutorial's IPs and field names are kept verbatim."],
    },
    {
        "slug": "ipinfo-io-alternative",
        "title": "ipinfo.io Alternative",
        "published": "",
        "url": "https://ipapi.is/blog/ipinfo-io-alternative.html",
        "summary": "Marketing/feature comparison positioning ipapi.is as an ipinfo.io alternative (fields, pricing, free tier).",
        "implementation": ["cmd/ipapi/main.go (compatible response schema and flags used in the comparison)", "pipelines/build_site.py (competitor/feature page)"],
        "workflow": ".github/workflows/ci.yml",
        "notes": ["Not an algorithm post; the comparable API surface (fields, formats, bulk, ASN, error codes, keyless vs keyed tiers) is implemented in the API server."],
    },
    {
        "slug": "ipinfo-io-is-worse-than-ipapi-is",
        "title": "ipinfo.io has worse data accuracy than ipapi.is",
        "published": "",
        "url": "https://ipapi.is/blog/ipinfo-io-is-worse-than-ipapi-is.html",
        "summary": "Accuracy comparison of company/type data between ipapi.is and ipinfo.io using a manual ground-truth sample.",
        "implementation": ["pipelines/build_db.py (WHOIS-derived company/type accuracy)", "pipelines/whois_bulk.py (correct handling of RIPE org handles, ARIN customer delegations, national registries)"],
        "workflow": ".github/workflows/data-build.yml",
        "notes": ["Comparison study; the underlying data-quality mechanisms (most-specific WHOIS record, organisation resolution via org handles, ARIN customer delegations via RDAP, national registry dumps JPNIC/KRNIC/TWNIC) are implemented in the data pipelines."],
    },
    {
        "slug": "ip-to-company-accuracy",
        "title": "IP to Company Accuracy",
        "published": "2024-08-31",
        "url": "https://ipapi.is/blog/ip-to-company-accuracy.html",
        "summary": "300-IP manual ground truth comparing company.name and company.type; ipapi.is 97.00% name / 98.33% type vs ipinfo.io 95.33%/92.33% and ipdata.co 86.33%/9.00%.",
        "implementation": ["pipelines/build_db.py (enrich_whois: company name/domain/type)", "pipelines/common.py (classify_org_type, pick_org_domain)", "cmd/ipapi/main.go (company object)"],
        "workflow": ".github/workflows/data-build.yml",
        "notes": ["The study's 300-IP dataset is external; the classification rules for hosting/isp/education/government/banking/business and domain extraction are implemented and tested."],
    },
    {
        "slug": "whois-accuracy-ip-to-company-apis",
        "title": "WHOIS Accuracy Benchmark: IP to Company APIs (2025)",
        "published": "2025-10-12",
        "url": "https://ipapi.is/blog/whois-accuracy-ip-to-company-apis.html",
        "summary": "109-IP WHOIS audit across six APIs. Highlights fringe WHOIS formats: ARIN customer delegation CustName records, KRNIC/JPNIC non-standard formats, RIPE org-name resolution; 98.2% for ipapi.is.",
        "implementation": [
            "pipelines/whois_bulk.py (RIPE/APNIC/AFRINIC/LACNIC RPSL parsing incl. org handle resolution; JPNIC/KRNIC/TWNIC dumps supported via apnic dbase files)",
            "pipelines/rdap.py (ARIN customer delegations via RDAP entities)",
            "pipelines/whois_scraper.py (individual network lookups for fringe records)",
        ],
        "workflow": ".github/workflows/data-build.yml",
        "notes": ["JPNIC/KRNIC/TWNIC dumps (https://ftp.apnic.net/apnic/dbase/data/*.db.gz) are listed in whois_bulk.py's APNIC sources; the Actions workflow downloads the RIR dumps and runs RDAP for ARIN/LACNIC."],
    },
    {
        "slug": "an-honest-comparison-of-ipapi.is-to-its-competitors",
        "title": "An honest Comparison of ipapi.is to its Competitors",
        "published": "2024-07-08",
        "url": "https://ipapi.is/blog/an-honest-comparison-of-ipapi.is-to-its-competitors.html",
        "summary": "Methodology comparison (generic 100-IP, geolocation 31-IP, VPN 50-IP datasets) with published raw API responses and ground truth; accuracy formula (TP+TN)/(TP+TN+FP+FN).",
        "implementation": ["pipelines/geo_benchmark.py (accuracy metrics + dataset publishing)", "cmd/ipapi/main.go (response fields compared: is_datacenter, company.name/type, asn.name/type, location, is_vpn)"],
        "workflow": ".github/workflows/ci.yml",
        "notes": ["The comparison's external API responses belong to third parties; the comparable fields and the accuracy computation are implemented."],
    },
]

INCOLUMITAS_POSTS = [
    {
        "slug": "find-the-asn-for-any-ip-address",
        "title": "How to find the ASN for any IP Address?",
        "published": "2022-07-31",
        "url": "https://incolumitas.com/2022/07/31/Find-the-ASN-for-any-IP-Address/",
        "implementation": ["pipelines/bgp.py (APNIC thyme.apnic.net bgp.ipv4, bgp.ipv6, data-ASnet origin ASN + ASN descriptions)", "cmd/ipapi/main.go (asn object, ASN query with prefixes/prefixesIPv6)"],
        "workflow": ".github/workflows/data-build.yml",
        "notes": ["Same three files as the post (IPv4 prefixes->ASN, IPv6 prefixes->ASN, ASN names), fetched daily in the scheduled build."],
    },
    {
        "slug": "find-out-if-an-ip-address-belongs-to-a-hosting-provider",
        "title": "How to find out if an IP address belongs to a Hosting / Cloud Provider?",
        "published": "2022-03-09",
        "url": "https://incolumitas.com/2022/03/09/find-out-if-an-IP-address-belongs-to-a-hosting-provider/",
        "implementation": ["pipelines/cloud_ranges.py (AWS, GCP, Azure Service Tags, Oracle, Cloudflare published ranges)", "pipelines/whois_bulk.py + rdap.py (WHOIS/RDAP lookups)", "pipelines/hosting_detect.py + textclass.py (website classification)", "pipelines/build_db.py (WHOIS/ASN hosting classification)"],
        "workflow": ".github/workflows/data-build.yml",
        "notes": ["Implements all three ideas from the post: self-published ranges, WHOIS/RDAP classification, and website classification; RIPEstat is not required because RIR bulk dumps + RDAP cover the same objects."],
    },
    {
        "slug": "check-if-an-ip-address-belongs-to-a-datacenter",
        "title": "API to Check if an IP Address belongs to a Datacenter / Cloud Provider",
        "published": "2021-06-20",
        "url": "https://incolumitas.com/2021/06/20/check-if-an-IP-address-belongs-to-a-datacenter/",
        "implementation": ["pipelines/cloud_ranges.py", "cmd/ipapi/main.go (datacenter object with provider region/service metadata per cloud)"],
        "workflow": ".github/workflows/data-build.yml",
        "notes": ["Cloud range metadata (AWS region/service/network_border_group, Azure platform/systemService/regionId/scope) is exposed in the datacenter object."],
    },
    {
        "slug": "7-different-ways-to-detect-proxies",
        "title": "7 different ways to detect Proxies",
        "published": "2021-10-16",
        "url": "https://incolumitas.com/2021/10/16/7-different-ways-to-detect-proxies/",
        "implementation": ["web/proxy-tests.js (latency, WebRTC, TCP/IP OS vs UA, open ports, datacenter IP, DNS leak, proxy headers, timezone mismatch)", "pipelines/abuser_score.py (firehol_anonymous/firehol_proxies for is_proxy)", "cmd/ipapi/main.go (is_proxy, is_datacenter)"],
        "workflow": ".github/workflows/enrich.yml",
        "notes": ["Client-side tests run in the browser page; server-side verdicts (TCP/IP fingerprint, proxy headers, DNS resolver) are part of the documented test endpoint contract."],
    },
    {
        "slug": "detecting-proxies-and-vpn-with-latencies",
        "title": "Detecting Proxies and VPN's with Latency Measurements",
        "published": "2021-06-07",
        "url": "https://incolumitas.com/2021/06/07/detecting-proxies-and-vpn-with-latencies/",
        "implementation": ["web/proxy-tests.js (websocketLatency: 10 echo messages, median; compares with server handshake RTT)"],
        "workflow": ".github/workflows/ci.yml",
        "notes": ["WebSocket echo latency implementation matches the post's code (N=10, median, performance.now()); the server-side SYN/SYN-ACK RTT measurement is the test endpoint's handshake_rtt_ms field."],
    },
    {
        "slug": "is-this-a-valid-method-to-detect-proxies",
        "title": "Is this a valid method to detect Proxies?",
        "published": "2021-11-26",
        "url": "https://incolumitas.com/2021/11/26/is-this-a-valid-method-to-detect-proxies/",
        "implementation": ["web/proxy-tests.js (timezoneTest + latency comparison)"],
        "workflow": ".github/workflows/ci.yml",
        "notes": ["Covers the IP timezone vs browser timezone mismatch test referenced by the ipapi.is about page and the latency side-channel method."],
    },
    {
        "slug": "tcp-ip-fingerprinting-for-vpn-and-proxy-detection",
        "title": "TCP/IP Fingerprinting for VPN and Proxy Detection",
        "published": "2021-03-13",
        "url": "https://incolumitas.com/2021/03/13/tcp-ip-fingerprinting-for-vpn-and-proxy-detection/",
        "implementation": ["web/proxy-tests.js (uaOS comparison against server tcp_os)", "internal/dnsq (raw packet parsing patterns for header fields)"],
        "workflow": ".github/workflows/ci.yml",
        "notes": ["The SYN-packet OS fingerprint (TTL, window, MSS, TCP options) is captured server-side by the test endpoint and compared with the UA OS client-side, as in the post."],
    },
    {
        "slug": "detecting-scraping-services",
        "title": "Detecting scraping services",
        "published": "2021-03-11",
        "url": "https://incolumitas.com/2021/03/11/detecting-scraping-services/",
        "implementation": ["web/botdetect.js (fingerprint consistency: platform vs UA, plugins, media devices, WebGL renderer, timezone, screen)"],
        "workflow": ".github/workflows/ci.yml",
        "notes": ["Implements the inconsistencies the post found (platform vs UA, identical fingerprints, plugins/media devices, WebGL renderer)."],
    },
    {
        "slug": "detecting-bots-with-browser-red-pills",
        "title": "Browser Red Pills: Why are you browsing my website from AWS Lambda?",
        "published": "2021-01-17",
        "url": "https://incolumitas.com/2021/01/17/detecting-bots-with-browser-red-pills/",
        "implementation": ["web/botdetect.js (baselineOperation memory/text baseline vs differentialOperation canvas/WebGL, redpill_ratio)"],
        "workflow": ".github/workflows/ci.yml",
        "notes": ["Same baseline/differential structure as the post (memory baseline 40,000 pushes/pops; canvas differential), exposed as timing probes."],
    },
    {
        "slug": "browser-based-port-scanning",
        "title": "Browser based Port Scanning with JavaScript",
        "published": "2021-01-10",
        "url": "https://incolumitas.com/2021/01/10/browser-based-port-scanning/",
        "implementation": ["web/proxy-tests.js (scanLocalhost: WebSocket timing probes on 9050/9150/3128/1080/8080/8888/8118/10809)"],
        "workflow": ".github/workflows/ci.yml",
        "notes": ["WebSocket connection timing to localhost ports, including Tor's 9050/9150, as in the post."],
    },
    {
        "slug": "on-high-precision-javascript-timers",
        "title": "On High-Precision JavaScript Timers",
        "published": "2021-12-18",
        "url": "https://incolumitas.com/2021/12/18/on-high-precision-javascript-timers/",
        "implementation": ["web/botdetect.js (timingProbes: performance.now() granularity measurement)"],
        "workflow": ".github/workflows/ci.yml",
        "notes": ["Measures the reduced performance.now() granularity (0.1 ms in Chrome) as the post's base-precision experiment does."],
    },
    {
        "slug": "fingerprinting-tls",
        "title": "Fingerprinting TLS - Core differences between TLS 1.2 and TLS 1.3",
        "published": "2022-01-18",
        "url": "https://incolumitas.com/2022/01/18/fingerprinting-TLS/",
        "implementation": ["web/proxy-tests.js (tls_fingerprint from server verdict)", "docs/incolumitas.md"],
        "workflow": ".github/workflows/ci.yml",
        "notes": ["TLS ClientHello fingerprinting is a server-side capture (JA3-style fields: ciphers, extensions, supported groups); the client test surface exposes the server verdict."],
    },
    {
        "slug": "behavioral-analysis-for-bot-detection",
        "title": "Behavioral Analysis for Bot Detection / Recording Mouse Movements",
        "published": "2021-04-11",
        "url": "https://incolumitas.com/2021/04/11/bot-detection-with-behavioral-analysis/",
        "implementation": ["web/botdetect.js (startBehaviorCollector: mouse/keyboard events, interval distribution, coefficient of variation, trajectory points)"],
        "workflow": ".github/workflows/ci.yml",
        "notes": ["Collects interaction timing statistics used to separate scripted, uniform input from human input."],
    },
    {
        "slug": "detecting-brightdata-data-collector-as-bot",
        "title": "Detecting Brightdata's (formerly Luminati Networks) Data Collector as a Bot",
        "published": "2021-06-05",
        "url": "https://incolumitas.com/2021/06/05/detecting-brightdata-data-collector-as-bot/",
        "implementation": ["web/botdetect.js (fingerprint consistency: platform vs UA, plugins, media devices, WebGL renderer, timezone, screen, languages)"],
        "workflow": ".github/workflows/ci.yml",
        "notes": ["Implements the fingerprint-consistency checks used to unmask scraping-service data collectors."],
    },
    {
        "slug": "on-the-architecture-of-bot-detection-services",
        "title": "On the Architecture of Bot Detection Services",
        "published": "2021-07-18",
        "url": "https://incolumitas.com/2021/07/18/on-the-architecture-of-bot-detection-services/",
        "implementation": ["web/botdetect.js (layered signal collection: automation, headless, hardware timing, behavioural)", "cmd/ipapi/main.go (IP reputation layer: datacenter/VPN/Tor/proxy/abuser/crawler)"],
        "workflow": ".github/workflows/ci.yml",
        "notes": ["The architecture's layers (IP reputation + browser signals + behavioural analysis) are implemented across the API server and botdetect.js."],
    },
    {
        "slug": "botstop-io-and-the-machine-behind-the-browser",
        "title": "botstop.io / The Machine Behind the Browser (Chrome automation signals and timing side channels)",
        "published": "2026-11-10",
        "url": "https://incolumitas.com/2026/11/10/the-machine-behind-the-browser/",
        "implementation": ["web/botdetect.js (C1/C2 CDP Runtime.enable getter + stack probes, init-script probe, H2/H3/H4 headless signals, F1/F3/F4, S1/S2/S4, hardware timing probes, 0-100 score and human/suspicious/automated verdict)"],
        "workflow": ".github/workflows/ci.yml",
        "notes": ["Signal groups and scoring follow the post's 19-signal taxonomy; a few signals (S6 icon fetch, P1 prerender attachment) require server-side observation and are documented rather than faked."],
    },
]


def to_markdown():
    lines = ["# Audit map: every blog post -> implementation", ""]
    lines.append("Generated from `pipelines/audit_map.py`. Each entry names the code that implements the post, the GitHub Actions workflow that exercises it, and honest notes on scope and scale.")
    lines.append("")
    lines.append("## ipapi.is blog posts")
    lines.append("")
    for p in IPAPI_POSTS:
        lines.append(f"### [{p['title']}]({p['url']})")
        if p.get("published"):
            lines.append(f"*Published: {p['published']}*")
        lines.append("")
        lines.append(f"**What the post does:** {p['summary']}")
        lines.append("")
        lines.append("**Implementation:**")
        for i in p["implementation"]:
            lines.append(f"- `{i}`" if not i.startswith("pipelines/") else f"- `{i}`")
        lines.append("")
        lines.append(f"**Workflow:** `{p['workflow']}`")
        lines.append("")
        lines.append("**Audit notes:**")
        for n in p["notes"]:
            lines.append(f"- {n}")
        lines.append("")
    lines.append("## incolumitas.com (author's blog) posts")
    lines.append("")
    for p in INCOLUMITAS_POSTS:
        lines.append(f"### [{p['title']}]({p['url']})")
        lines.append(f"*Published: {p['published']}*")
        lines.append("")
        lines.append("**Implementation:**")
        for i in p["implementation"]:
            lines.append(f"- `{i}`")
        lines.append("")
        lines.append(f"**Workflow:** `{p['workflow']}`")
        lines.append("")
        lines.append("**Audit notes:**")
        for n in p["notes"]:
            lines.append(f"- {n}")
        lines.append("")
    return "\n".join(lines)
