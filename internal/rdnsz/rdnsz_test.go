package rdnsz

import (
	"bytes"
	"fmt"
	"testing"
)

func TestTemplates(t *testing.T) {
	ip, _ := ParseIP("100.34.2.29")
	cases := []struct {
		host string
		kind uint8
	}{
		{"pool-100-34-2-29.phlapa.fios.verizon.net", tmplDashed},
		{"host.100.34.2.29.example.net", tmplDotted},
		{"BC9CEB89.catv.pool.telekom.hu", tmplNone}, // 188.156.235.137 != 100.34.2.29
		{"29.2.34.100.static.example", tmplReversed},
	}
	for _, c := range cases {
		tmpl, kind := ApplyTemplate(c.host, ip)
		if kind != c.kind {
			t.Fatalf("host %q: kind=%d want %d", c.host, kind, c.kind)
		}
		got := Reconstruct(tmpl, kind, ip)
		if got != c.host {
			t.Fatalf("reconstruct %q -> %q", c.host, got)
		}
	}
	// hex decoration
	ip2, _ := ParseIP("188.156.235.137")
	tmpl, kind := ApplyTemplate("BC9CEB89.catv.pool.telekom.hu", ip2)
	if kind != tmplHex || tmpl != "\x00.catv.pool.telekom.hu" {
		t.Fatalf("hex template: kind=%d tmpl=%q", kind, tmpl)
	}
	if Reconstruct(tmpl, kind, ip2) != "BC9CEB89.catv.pool.telekom.hu" {
		t.Fatalf("hex reconstruct failed")
	}
}

func TestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	w, err := NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	// More than one block to exercise block boundaries + delta encoding.
	n := BlockRecords + 123
	for i := 0; i < n; i++ {
		ip := uint32(0x01000000 + i*7)
		rec := Record{IP: ip}
		switch i % 6 {
		case 0:
			rec.Status = StatusHasPtr
			rec.Hostname = fmt.Sprintf("pool-%d-%d-%d-%d.example.net", byte(ip>>24), byte(ip>>16), byte(ip>>8), byte(ip))
			rec.FCrDNS = i%2 == 0
		case 1:
			rec.Status = StatusNXDomain
		case 2:
			rec.Status = StatusTimeout
		case 3:
			rec.Status = StatusServFail
		case 4:
			rec.Status = StatusNoErrorEmpty
		case 5:
			rec.Status = StatusNetError
		}
		if err := w.Write(rec); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	rd, err := NewReader(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	defer rd.Close()
	count := 0
	for {
		rec, err := rd.Next()
		if err != nil {
			break
		}
		i := count
		ip := uint32(0x01000000 + i*7)
		if rec.IP != ip {
			t.Fatalf("record %d: ip=%d want %d", i, rec.IP, ip)
		}
		wantStatus := []uint8{StatusHasPtr, StatusNXDomain, StatusTimeout, StatusServFail, StatusNoErrorEmpty, StatusNetError}[i%6]
		if rec.Status != wantStatus {
			t.Fatalf("record %d: status=%d want %d", i, rec.Status, wantStatus)
		}
		if wantStatus == StatusHasPtr {
			wantHost := fmt.Sprintf("pool-%d-%d-%d-%d.example.net", byte(ip>>24), byte(ip>>16), byte(ip>>8), byte(ip))
			if rec.Hostname != wantHost {
				t.Fatalf("record %d: host=%q want %q", i, rec.Hostname, wantHost)
			}
		}
		count++
	}
	if count != n {
		t.Fatalf("read %d records, want %d", count, n)
	}
}
