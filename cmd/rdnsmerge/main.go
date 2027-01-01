// rdnsmerge folds an update crawl into a baseline shard.
//
// Merge semantics from the ipapi.is post "Update: Second IPv4 Reverse DNS
// Crawl":
//   - for every address that was re-crawled the newer observation wins;
//   - every address outside the target set keeps its baseline record untouched;
//   - grace policy: if an address had a valid hostname in the baseline and the
//     re-crawl only produced a transient failure (timeout, servfail, net
//     error), the known-good PTR record is kept. Only an authoritative
//     negative (nxdomain or empty NOERROR) removes a hostname;
//   - duplicate observations are deduplicated, first observation wins;
//   - output is itself a valid baseline for the next pass (same 20-way layout).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/kalabilla-hp/ipapi-clone/internal/rdnsz"
)

type stats struct {
	BaselineRecords   uint64            `json:"baseline_records"`
	UpdateRecords     uint64            `json:"update_records"`
	UpdateDuplicates  uint64            `json:"update_duplicates"`
	MergedRecords     uint64            `json:"merged_records"`
	NewerWins         uint64            `json:"newer_wins"`
	GracePreserved    uint64            `json:"grace_preserved"`
	StatusBefore      map[string]uint64 `json:"status_before"`
	StatusAfter       map[string]uint64 `json:"status_after"`
	RecoveredHostnames uint64           `json:"recovered_hostnames"`
	RemovedHostnames  uint64            `json:"removed_hostnames"`
	NetHostnameGain   int64             `json:"net_hostname_gain"`
	// churn on baseline has_ptr addresses that were re-crawled
	ChurnSameHostname    uint64 `json:"churn_same_hostname"`
	ChurnDifferentName   uint64 `json:"churn_different_hostname"`
	ChurnRemoved         uint64 `json:"churn_removed"`
	ChurnTransient       uint64 `json:"churn_transient"`
	// timeout recovery: baseline timeout -> update status
	TimeoutToStatus map[string]uint64 `json:"timeout_to_status"`
	// baseline servfail -> update status
	ServfailToStatus map[string]uint64 `json:"servfail_to_status"`
	// baseline has_ptr -> update status
	HasPtrToStatus map[string]uint64 `json:"has_ptr_to_status"`
}

type reader struct {
	rd  *rdnsz.Reader
	cur rdnsz.Record
	ok  bool
	f   *os.File
}

func openReader(path string) (*reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	rd, err := rdnsz.NewReader(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	r := &reader{rd: rd, f: f}
	if rec, err := rd.Next(); err == nil {
		r.cur = rec
		r.ok = true
	}
	return r, nil
}

func (r *reader) next() {
	if rec, err := r.rd.Next(); err == nil {
		r.cur = rec
		r.ok = true
	} else {
		r.ok = false
	}
}

func (r *reader) close() {
	if r.rd != nil {
		r.rd.Close()
	}
	r.f.Close()
}

func inc(m map[string]uint64, k string) { m[k]++ }

func main() {
	baselinePath := flag.String("baseline", "", "baseline .rdnsz shard")
	updatePaths := flag.String("updates", "", "comma separated update .rdnsz shards")
	outPath := flag.String("out", "merged.rdnsz", "merged output .rdnsz")
	statsPath := flag.String("stats", "", "JSON stats output")
	flag.Parse()
	if *baselinePath == "" || *updatePaths == "" {
		fmt.Fprintln(os.Stderr, "usage: rdnsmerge -baseline b.rdnsz -updates u1.rdnsz[,u2] -out merged.rdnsz -stats s.json")
		os.Exit(2)
	}
	base, err := openReader(*baselinePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "baseline:", err)
		os.Exit(1)
	}
	defer base.close()

	var updates []*reader
	for _, p := range strings.Split(*updatePaths, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		u, err := openReader(p)
		if err != nil {
			fmt.Fprintln(os.Stderr, "update:", err)
			os.Exit(1)
		}
		defer u.close()
		updates = append(updates, u)
	}

	outF, err := os.Create(*outPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	w, err := rdnsz.NewWriter(outF)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	st := stats{
		StatusBefore:     map[string]uint64{},
		StatusAfter:      map[string]uint64{},
		TimeoutToStatus:  map[string]uint64{},
		ServfailToStatus: map[string]uint64{},
		HasPtrToStatus:   map[string]uint64{},
	}

	// Stream merge: baseline is the outer sequence; updates are advanced in
	// lockstep. Each update reader yields its records in ascending IP order.
	lastUpdateIP := uint32(0)
	haveUpdate := false
	emit := func(rec rdnsz.Record) {
		if err := w.Write(rec); err != nil {
			fmt.Fprintln(os.Stderr, "write:", err)
			os.Exit(1)
		}
		st.MergedRecords++
		inc(st.StatusAfter, rdnsz.StatusName(rec.Status))
	}

	// Pull the smallest current IP among all update readers.
	peekMin := func() (rdnsz.Record, bool) {
		var best rdnsz.Record
		found := false
		for _, u := range updates {
			if !u.ok {
				continue
			}
			if !found || u.cur.IP < best.IP {
				best = u.cur
				found = true
			}
		}
		return best, found
	}
	advanceMin := func(ip uint32) {
		for _, u := range updates {
			if u.ok && u.cur.IP == ip {
				u.next()
			}
		}
	}

	for base.ok || func() bool { _, ok := peekMin(); return ok }() {
		var upd rdnsz.Record
		hasUpd := false
		if u, ok := peekMin(); ok {
			// Handle update-only addresses before the baseline cursor.
			if !base.ok || u.IP < base.cur.IP {
				if haveUpdate && u.IP == lastUpdateIP {
					// duplicate observation inside update: first wins
					st.UpdateDuplicates++
					advanceMin(u.IP)
					continue
				}
				upd = u
				hasUpd = true
				advanceMin(u.IP)
				lastUpdateIP = u.IP
				haveUpdate = true
				st.UpdateRecords++
				inc(st.StatusBefore, "new_address")
				emit(upd)
				st.RecoveredHostnames += 0 // counted below
				continue
			}
			if u.IP == base.cur.IP {
				upd = u
				hasUpd = true
				advanceMin(u.IP)
			}
		}
		b := base.cur
		base.next()
		st.BaselineRecords++
		inc(st.StatusBefore, rdnsz.StatusName(b.Status))
		if !hasUpd {
			// outside the target set: untouched
			emit(b)
			continue
		}
		st.UpdateRecords++
		// duplicate update observations: the first one already applied
		if haveUpdate && upd.IP == lastUpdateIP {
			st.UpdateDuplicates++
			emit(b)
			continue
		}
		lastUpdateIP = upd.IP
		haveUpdate = true
		st.NewerWins++

		merged := upd
		// grace policy
		if b.Status == rdnsz.StatusHasPtr && rdnsz.IsTransient(upd.Status) {
			merged = b
			st.GracePreserved++
		}
		if b.Status == rdnsz.StatusHasPtr {
			switch upd.Status {
			case rdnsz.StatusHasPtr:
				if upd.Hostname == b.Hostname {
					st.ChurnSameHostname++
					inc(st.HasPtrToStatus, "same_hostname")
				} else {
					st.ChurnDifferentName++
					inc(st.HasPtrToStatus, "different_hostname")
				}
			case rdnsz.StatusNXDomain, rdnsz.StatusNoErrorEmpty:
				st.ChurnRemoved++
				inc(st.HasPtrToStatus, "authoritative_negative")
			default:
				st.ChurnTransient++
				inc(st.HasPtrToStatus, "transient_failure")
			}
		}
		if b.Status == rdnsz.StatusTimeout {
			inc(st.TimeoutToStatus, rdnsz.StatusName(upd.Status))
		}
		if b.Status == rdnsz.StatusServFail {
			inc(st.ServfailToStatus, rdnsz.StatusName(upd.Status))
		}
		if b.Status != rdnsz.StatusHasPtr && upd.Status == rdnsz.StatusHasPtr {
			st.RecoveredHostnames++
		}
		if b.Status == rdnsz.StatusHasPtr && merged.Status != rdnsz.StatusHasPtr {
			st.RemovedHostnames++
		}
		emit(merged)
	}
	if err := w.Close(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := outF.Close(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	st.NetHostnameGain = int64(st.RecoveredHostnames) - int64(st.RemovedHostnames)
	if *statsPath != "" {
		b, _ := json.MarshalIndent(st, "", "  ")
		_ = os.WriteFile(*statsPath, b, 0o644)
	}
	fmt.Printf("merged=%d grace_preserved=%d recovered=%d removed=%d statuses=%v\n",
		st.MergedRecords, st.GracePreserved, st.RecoveredHostnames, st.RemovedHostnames, st.StatusAfter)
}
