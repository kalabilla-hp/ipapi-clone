// rdnscrawl sweeps the routable IPv4 reverse DNS space and writes .rdnsz
// observation shards.
//
// Production design (ipapi.is "Crawling the complete IPv4 reverse DNS space"):
//   - fleet of 20 nodes, interleaved sharding ip % 20 == shard_id
//   - local unbound recursive resolver on every node
//   - 800 in-flight lookups per node
//   - baseline: 2 second timeout, 1 retry (2 attempts)
//   - update pass: 5 second timeout, 3 attempts, targets = has_ptr, timeout,
//     servfail only
//   - an honest DNS status is recorded for every queried address
//   - FCrDNS is checked for every valid PTR record
//
// GitHub Actions runs a bounded slice of a shard (-max-seconds / -limit) so a
// workflow completes well inside the 6h job limit; the same binary with
// -max-seconds 0 and a fleet of runners performs the complete 3.7B sweep.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/kalabilla-hp/ipapi-clone/internal/bogon"
	"github.com/kalabilla-hp/ipapi-clone/internal/dnsq"
	"github.com/kalabilla-hp/ipapi-clone/internal/rdnsz"
)

type stats struct {
	Shard          int            `json:"shard"`
	Shards         int            `json:"shards"`
	Queried        uint64         `json:"queried"`
	StatusCounts   map[string]uint64 `json:"status_counts"`
	FcrdnsTrue     uint64         `json:"fcrdns_true"`
	FcrdnsChecked  uint64         `json:"fcrdns_checked"`
	DurationSec    float64        `json:"duration_sec"`
	LookupsPerSec  float64        `json:"lookups_per_sec"`
	Timeout        float64        `json:"timeout_sec"`
	Retries        int            `json:"retries"`
	Concurrency    int            `json:"concurrency"`
	Mode           string         `json:"mode"`
	TargetFilter   string         `json:"target_filter"`
	StartedAt      string         `json:"started_at"`
	FinishedAt     string         `json:"finished_at"`
	FirstIP        string         `json:"first_ip"`
	LastIP         string         `json:"last_ip"`
	TargetsLoaded  int            `json:"targets_loaded"`
	ZoneUndelegated uint64        `json:"zone_undelegated,omitempty"`
	ZoneDelegated   uint64        `json:"zone_delegated,omitempty"`
}

type targetSet struct {
	ips     []uint32
	status  map[uint32]uint8
	host    map[uint32]string
	fcrdns  map[uint32]bool
}

func loadTargets(path string) (*targetSet, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	rd, err := rdnsz.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer rd.Close()
	ts := &targetSet{status: map[uint32]uint8{}, host: map[uint32]string{}, fcrdns: map[uint32]bool{}}
	for {
		rec, err := rd.Next()
		if err != nil {
			break
		}
		// Update pass re-queries only what can change: has_ptr, timeout,
		// servfail. nxdomain/noerror_empty are definitive negatives and are
		// skipped entirely.
		if rec.Status == rdnsz.StatusHasPtr || rec.Status == rdnsz.StatusTimeout || rec.Status == rdnsz.StatusServFail {
			ts.ips = append(ts.ips, rec.IP)
			ts.status[rec.IP] = rec.Status
			ts.host[rec.IP] = rec.Hostname
			ts.fcrdns[rec.IP] = rec.FCrDNS
		}
	}
	sort.Slice(ts.ips, func(i, j int) bool { return ts.ips[i] < ts.ips[j] })
	return ts, nil
}

func containsSorted(a []uint32, v uint32) bool {
	i := sort.Search(len(a), func(i int) bool { return a[i] >= v })
	return i < len(a) && a[i] == v
}

func main() {
	shard := flag.Int("shard", 0, "shard id (0..shards-1)")
	shards := flag.Int("shards", 20, "number of shards (ip % shards == shard)")
	out := flag.String("out", "shard.rdnsz", "output .rdnsz file")
	resolvers := flag.String("resolvers", "127.0.0.1:53", "comma separated recursive resolver addresses")
	concurrency := flag.Int("concurrency", 800, "in-flight lookups per node")
	timeout := flag.Duration("timeout", 2*time.Second, "per-query timeout")
	retries := flag.Int("retries", 1, "retries after the first attempt (attempts = retries+1)")
	maxSeconds := flag.Int("max-seconds", 0, "stop after this many seconds (0 = whole shard)")
	limitIPs := flag.Uint64("limit", 0, "stop after this many queried addresses (0 = unlimited)")
	targetsPath := flag.String("targets", "", "previous shard .rdnsz: re-query only has_ptr/timeout/servfail addresses")
	fcrdnsEnabled := flag.Bool("fcrdns", true, "perform forward-confirmed reverse DNS check")
	statsPath := flag.String("stats", "", "write JSON stats to this path")
	zoneProbe := flag.Bool("zone-probe", false, "probe /24 zones (SOA/NS) instead of per-IP PTR lookups")
	stride := flag.Uint64("stride", 1, "sample every Nth address within each shard (spreads a bounded run across the whole space)")
	startIP := flag.String("start", "", "optional first IPv4 address (inclusive)")
	endIP := flag.String("end", "", "optional last IPv4 address (inclusive)")
	flag.Parse()

	if *shards < 1 || *shard < 0 || *shard >= *shards {
		fmt.Fprintln(os.Stderr, "invalid shard configuration")
		os.Exit(2)
	}
	var servers []string
	for _, s := range strings.Split(*resolvers, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, ":") {
			s += ":53"
		}
		servers = append(servers, s)
	}
	res := dnsq.NewResolver(servers, *timeout)

	var lo, hi uint32 = 0, 0xFFFFFFFF
	if *startIP != "" {
		v, err := rdnsz.ParseIP(*startIP)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		lo = v
	}
	if *endIP != "" {
		v, err := rdnsz.ParseIP(*endIP)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		hi = v
	}

	var targets *targetSet
	if *targetsPath != "" {
		ts, err := loadTargets(*targetsPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "load targets:", err)
			os.Exit(1)
		}
		targets = ts
	}

	st := stats{
		Shard: *shard, Shards: *shards,
		StatusCounts: map[string]uint64{},
		Timeout: timeout.Seconds(), Retries: *retries, Concurrency: *concurrency,
		StartedAt: time.Now().UTC().Format(time.RFC3339),
		TargetFilter: func() string {
			if targets != nil {
				return "has_ptr,timeout,servfail"
			}
			return "all"
		}(),
	}
	if targets != nil {
		st.TargetsLoaded = len(targets.ips)
	}

	// Stop on SIGINT/SIGTERM (Actions cancels jobs) and still write stats.
	stopCh := make(chan struct{})
	var stopOnce sync.Once
	stop := func() { stopOnce.Do(func() { close(stopCh) }) }
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		stop()
	}()

	start := time.Now()
	deadline := time.Time{}
	if *maxSeconds > 0 {
		deadline = start.Add(time.Duration(*maxSeconds) * time.Second)
	}

	if *zoneProbe {
		st.Mode = "zoneprobe"
		runZoneProbe(res, *shard, *shards, lo, hi, *concurrency, deadline, stopCh, &st, *out, *statsPath, start)
		return
	}
	st.Mode = "crawl"

	f, err := os.Create(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "create out:", err)
		os.Exit(1)
	}
	w, err := rdnsz.NewWriter(f)
	if err != nil {
		fmt.Fprintln(os.Stderr, "writer:", err)
		os.Exit(1)
	}

	// Sequencer: workers produce (seq, record); the writer emits in IP order.
	type result struct {
		seq uint64
		rec rdnsz.Record
	}
	resCh := make(chan result, *concurrency)
	var writeErr error
	var wgWriter sync.WaitGroup
	var firstIP, lastIP uint32
	var haveIP bool
	wgWriter.Add(1)
	go func() {
		defer wgWriter.Done()
		pending := map[uint64]rdnsz.Record{}
		var next uint64
		for r := range resCh {
			pending[r.seq] = r.rec
			for {
				rec, ok := pending[next]
				if !ok {
					break
				}
				delete(pending, next)
				if writeErr == nil {
					if err := w.Write(rec); err != nil {
						writeErr = err
						stop()
					}
				}
				if !haveIP {
					firstIP = rec.IP
					haveIP = true
				}
				lastIP = rec.IP
				next++
			}
		}
	}()

	jobs := make(chan struct {
		seq uint64
		ip  uint32
	}, *concurrency)
	var wg sync.WaitGroup
	var queried uint64

	worker := func() {
		defer wg.Done()
		for j := range jobs {
			var rec rdnsz.Record
			rec.IP = j.ip
			var status int
			var host string
			var err error
			attempts := *retries + 1
			for a := 0; a < attempts; a++ {
				status, host, err = res.LookupPTR(j.ip)
				// Retry transient outcomes (timeout, servfail, net_error).
				if status == 2 || status == 3 || status == 5 {
					if a+1 < attempts {
						continue
					}
				}
				break
			}
			_ = err
			rec.Status = uint8(status)
			rec.Hostname = host
			if status == 0 && host != "" && *fcrdnsEnabled {
				rec.FCrDNS = res.ForwardConfirm(host, j.ip)
			}
			resCh <- result{seq: j.seq, rec: rec}
			atomic.AddUint64(&queried, 1)
		}
	}
	for i := 0; i < *concurrency; i++ {
		wg.Add(1)
		go worker()
	}

	// Feed addresses in ascending order, sharded by ip % shards.
	var seq uint64
	feedDone := false
feedLoop:
	for _, r := range bogon.Ranges() {
		s := r.Start
		if s < lo {
			s = lo
		}
		e := r.End
		if e > hi {
			e = hi
		}
		if s > e {
			continue
		}
		// first ip >= s with ip % shards == shard
		rem := s % uint32(*shards)
		var delta uint32
		if rem <= uint32(*shard) {
			delta = uint32(*shard) - rem
		} else {
			delta = uint32(*shards) - rem + uint32(*shard)
		}
		ip := uint64(s) + uint64(delta)
		for ip <= uint64(e) {
			select {
			case <-stopCh:
				feedDone = true
				break feedLoop
			default:
			}
			if !deadline.IsZero() && time.Now().After(deadline) {
				feedDone = true
				break feedLoop
			}
			if *limitIPs > 0 && atomic.LoadUint64(&queried) >= *limitIPs {
				feedDone = true
				break feedLoop
			}
			u := uint32(ip)
			if *stride > 1 && (uint64(u)/uint64(*shards))%*stride != 0 {
				ip += uint64(*shards)
				continue
			}
			if targets != nil && !containsSorted(targets.ips, u) {
				ip += uint64(*shards)
				continue
			}
			select {
			case <-stopCh:
				feedDone = true
				break feedLoop
			case jobs <- struct {
				seq uint64
				ip  uint32
			}{seq, u}:
				seq++
			}
			ip += uint64(*shards)
		}
	}
	_ = feedDone
	close(jobs)
	wg.Wait()
	close(resCh)
	wgWriter.Wait()
	if err := w.Close(); err != nil && writeErr == nil {
		writeErr = err
	}
	if err := f.Close(); err != nil && writeErr == nil {
		writeErr = err
	}
	if writeErr != nil {
		fmt.Fprintln(os.Stderr, "write error:", writeErr)
		os.Exit(1)
	}

	// Recompute status counts + FCrDNS counters from the written shard so the
	// stats always describe the artifact on disk.
	rf, err := os.Open(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	rd, err := rdnsz.NewReader(rf)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var total, ftrue, fchecked uint64
	for {
		rec, err := rd.Next()
		if err != nil {
			break
		}
		total++
		st.StatusCounts[rdnsz.StatusName(rec.Status)]++
		if rec.Status == rdnsz.StatusHasPtr {
			fchecked++
			if rec.FCrDNS {
				ftrue++
			}
		}
	}
	rd.Close()
	rf.Close()
	st.Queried = total
	st.FcrdnsTrue = ftrue
	st.FcrdnsChecked = fchecked
	if haveIP {
		st.FirstIP = rdnsz.FormatIP(firstIP)
		st.LastIP = rdnsz.FormatIP(lastIP)
	}
	elapsed := time.Since(start)
	st.DurationSec = elapsed.Seconds()
	if elapsed > 0 {
		st.LookupsPerSec = float64(total) / elapsed.Seconds()
	}
	st.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	writeStats(st, *statsPath)
	fmt.Printf("shard=%d queried=%d statuses=%v fcrdns=%d/%d duration=%.1fs rate=%.1f/s\n",
		*shard, total, st.StatusCounts, ftrue, fchecked, elapsed.Seconds(), st.LookupsPerSec)
}

func writeStats(st stats, path string) {
	b, _ := json.MarshalIndent(st, "", "  ")
	if path != "" {
		_ = os.WriteFile(path, b, 0o644)
	}
}

func runZoneProbe(res *dnsq.Resolver, shard, shards int, lo, hi uint32, concurrency int, deadline time.Time,
	stopCh chan struct{}, st *stats, out, statsPath string, start time.Time) {
	type probeResult struct {
		Network   string `json:"network"`
		Delegated bool   `json:"delegated"`
		Error     string `json:"error,omitempty"`
	}
	f, _ := os.Create(out)
	defer f.Close()
	enc := json.NewEncoder(f)

	// /24 networks: network address has low byte 0; shard by /24 index % shards.
	type job struct{ network uint32 }
	jobs := make(chan job, concurrency*2)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var undelegated, delegated uint64
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				ok, err := res.ZoneProbe(j.network)
				pr := probeResult{Network: fmt.Sprintf("%d.%d.%d.0/24", byte(j.network>>24), byte(j.network>>16), byte(j.network>>8)), Delegated: ok}
				if err != nil {
					pr.Error = err.Error()
				}
				mu.Lock()
				if ok {
					delegated++
				} else {
					undelegated++
				}
				_ = enc.Encode(pr)
				mu.Unlock()
			}
		}()
	}
	// iterate /24 network addresses inside [lo, hi] and routable space
	for _, r := range bogon.Ranges() {
		s := r.Start & 0xFFFFFF00
		e := r.End
		if s < (lo & 0xFFFFFF00) {
			s = lo & 0xFFFFFF00
		}
		if e > hi {
			e = hi
		}
		if s > e {
			continue
		}
		for n := uint64(s); n <= uint64(e); n += 256 {
			// shard by (network >> 8) % shards so every shard gets an even share
			idx := uint32(n >> 8)
			if idx%uint32(shards) != uint32(shard) {
				continue
			}
			if !deadline.IsZero() && time.Now().After(deadline) {
				break
			}
			select {
			case <-stopCh:
				goto done
			default:
			}
			select {
			case <-stopCh:
				goto done
			case jobs <- job{uint32(n)}:
			}
		}
	}
done:
	close(jobs)
	wg.Wait()
	st.Queried = delegated + undelegated
	st.ZoneDelegated = delegated
	st.ZoneUndelegated = undelegated
	st.DurationSec = time.Since(start).Seconds()
	st.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	writeStats(*st, statsPath)
	fmt.Printf("zone-probe shard=%d delegated=%d undelegated=%d\n", shard, delegated, undelegated)
}

var _ = strconv.Itoa
