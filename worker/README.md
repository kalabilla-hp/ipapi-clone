# ipapi-clone Cloudflare Worker API

A free-plan Cloudflare Worker that serves the same ipapi.is-compatible JSON
schema as `cmd/ipapi`, backed by a single D1 database (`ipapi-clone`).

## Why the data is packed into bucket rows

D1's free plan allows 5M row reads/day, **100k row writes/day**, 500 MB per
database and 5 GB total. The sample database has ~3.65M records, so importing
one row per record would exceed the daily write limit. Instead
`pipelines/export_worker_data.py` packs the data:

| key | content |
|---|---|
| `b:<a.b>` | one row per /16 bucket: `<header json>\n<payload>`; header maps each /24 slice to `[part,offset,len]`; slices larger than 45 KB are split into extra rows `b:<a.b>:<part>` |
| `g:<b14>` | records spanning a /24, grouped per /14 |
| `a:<asn>>8>` | ASN records, 256 per row |
| `p:<asn>>8>` | ASN prefixes, 256 per row |

Result: **~48,000 rows written** (under the 100k/day limit), each lookup reads
3–5 rows and parses a few KB of JSON (well under the 10 ms CPU limit).

## Free-plan / billing safety

* Only Workers Free + D1 Free are used: no R2, no KV, no custom domains, no
  paid features, `workers_dev = true` only.
* On the Free plan the limits are hard limits: requests fail when exceeded,
  nothing is billed.
* Usage stays tiny: ~38k rows written once (limit 100k/day), reads are 3–4
  rows per request (limit 5M/day), database ~300 MB (limit 500 MB).

## Deploy

```bash
# 1. one-time: create the D1 database and put its id in wrangler.toml
npx wrangler d1 create ipapi-clone

# 2. generate data.sql + src/countries.js from the committed sample DB
python3 pipelines/export_worker_data.py --db data/ipdb.sqlite.gz --out worker/data.sql

# 3. import (only needed when the data changes)
cd worker
npx wrangler d1 execute ipapi-clone --remote --file=data.sql --yes

# 4. deploy
npx wrangler deploy
```

Authentication: `wrangler login` (OAuth) or `CLOUDFLARE_API_TOKEN` with
Workers Scripts:Edit + D1:Edit.

## Live deployment

* Worker: https://ipapi-clone.kalabilla-hp-ipapi.workers.dev
* D1: `ipapi-clone` (`5aa6929e-dfe0-48ba-9884-823306cf04f4`), ~322 MB, 49.6k rows
* Demo key: `demo` (`API_KEYS` in wrangler.toml); keyless = short response

```bash
curl "https://ipapi-clone.kalabilla-hp-ipapi.workers.dev/?q=8.8.8.8"
curl "https://ipapi-clone.kalabilla-hp-ipapi.workers.dev/?q=8.8.8.8&key=demo"
```

## Usage

```bash
curl "https://ipapi-clone.<subdomain>.workers.dev/?q=8.8.8.8"            # keyless short
curl "https://ipapi-clone.<subdomain>.workers.dev/?q=8.8.8.8&key=demo"   # full keyed
curl "https://ipapi-clone.<subdomain>.workers.dev/?q=AS15169&key=demo"
curl -X POST "https://ipapi-clone.<subdomain>.workers.dev/" \
  -H "Authorization: Bearer demo" -H "Content-Type: application/json" \
  -d '{"ips":["8.8.8.8","1.1.1.1","AS15169"]}'
```

`API_KEYS` in `wrangler.toml` lists accepted keys (default `demo`).
