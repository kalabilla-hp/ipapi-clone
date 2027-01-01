.PHONY: test build api site crawl-clean

test:
	go test ./...
	python3 -m unittest tests/test_pipelines.py -v

build:
	go build ./...

api:
	go run ./cmd/ipapi -db data/ipdb.sqlite.gz -keys devkey

site:
	python3 pipelines/build_site.py

crawl-small:
	go run ./cmd/rdnscrawl -start 1.1.1.0 -end 1.1.1.255 -shards 1 -resolvers 1.1.1.1:53 -out /tmp/sample.rdnsz -stats /tmp/sample.json
	python3 pipelines/rdnsz.py /tmp/sample.rdnsz
