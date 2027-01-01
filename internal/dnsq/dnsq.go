// Package dnsq is a minimal DNS client used by the IPv4 reverse-DNS crawler.
//
// It speaks directly to the local recursive resolver (unbound on every crawler
// node in the production design) over UDP and returns the exact DNS status of
// every query, which is what makes the .rdnsz dataset record negative answers
// (nxdomain, noerror_empty, timeout, servfail, refused, net_error) instead of
// only the hostnames that resolved.
package dnsq

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	TypeA    = 1
	TypePTR  = 12
	TypeAAAA = 28
	ClassIN  = 1
)

const (
	RcodeNoError  = 0
	RcodeFormErr  = 1
	RcodeServFail = 2
	RcodeNXDomain = 3
	RcodeNotImp   = 4
	RcodeRefused  = 5
)

// Answer is one parsed resource record.
type Answer struct {
	Name  string
	Type  uint16
	TTL   uint32
	Value string // PTR hostname, A/AAAA address
}

// Result is the outcome of a single DNS query.
type Result struct {
	Rcode   int
	Answers []Answer
	Err     error
	Elapsed time.Duration
}

// Resolver sends DNS queries to a list of recursive resolvers.
type Resolver struct {
	Servers []string
	Timeout time.Duration
}

func NewResolver(servers []string, timeout time.Duration) *Resolver {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return &Resolver{Servers: servers, Timeout: timeout}
}

func randomID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint16(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint16(b[:])
}

// encodeName encodes a domain name into DNS wire format (no compression).
func encodeName(name string) []byte {
	name = strings.TrimSuffix(name, ".")
	var out []byte
	if name != "" {
		for _, label := range strings.Split(name, ".") {
			if len(label) > 63 {
				label = label[:63]
			}
			out = append(out, byte(len(label)))
			out = append(out, label...)
		}
	}
	return append(out, 0)
}

func buildQuery(id uint16, name string, qtype uint16) []byte {
	buf := make([]byte, 0, 64)
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT
	buf = append(buf, hdr[:]...)
	buf = append(buf, encodeName(name)...)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], ClassIN)
	return append(buf, tail[:]...)
}

// decodeName decodes a DNS name at off, following compression pointers.
// Returns the name and the offset just past the name in the original stream.
func decodeName(msg []byte, off int) (string, int, error) {
	var labels []string
	origEnd := -1
	jumped := 0
	for {
		if off >= len(msg) {
			return "", 0, errors.New("truncated name")
		}
		l := int(msg[off])
		if l == 0 {
			off++
			break
		}
		if l&0xC0 == 0xC0 {
			if off+1 >= len(msg) {
				return "", 0, errors.New("truncated pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3FFF)
			if origEnd < 0 {
				origEnd = off + 2
			}
			off = ptr
			jumped++
			if jumped > 32 {
				return "", 0, errors.New("pointer loop")
			}
			continue
		}
		off++
		if off+l > len(msg) {
			return "", 0, errors.New("truncated label")
		}
		labels = append(labels, string(msg[off:off+l]))
		off += l
	}
	if origEnd < 0 {
		origEnd = off
	}
	return strings.Join(labels, "."), origEnd, nil
}

func parseResponse(id uint16, msg []byte) (Result, error) {
	if len(msg) < 12 {
		return Result{}, errors.New("short response")
	}
	if binary.BigEndian.Uint16(msg[0:2]) != id {
		return Result{}, errors.New("id mismatch")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	rcode := int(flags & 0x000F)
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	for i := 0; i < qd; i++ {
		_, next, err := decodeName(msg, off)
		if err != nil {
			return Result{}, err
		}
		off = next + 4
	}
	res := Result{Rcode: rcode}
	for i := 0; i < an; i++ {
		name, next, err := decodeName(msg, off)
		if err != nil {
			return Result{}, err
		}
		off = next
		if off+10 > len(msg) {
			return Result{}, errors.New("truncated answer")
		}
		atype := binary.BigEndian.Uint16(msg[off : off+2])
		ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return Result{}, errors.New("truncated rdata")
		}
		rdata := msg[off : off+rdlen]
		ans := Answer{Name: name, Type: atype, TTL: ttl}
		switch atype {
		case TypePTR:
			// rdata is a (possibly compressed) domain name; offsets are
			// relative to the whole message.
			hn, _, err := decodeName(msg, off)
			if err != nil {
				return Result{}, err
			}
			ans.Value = strings.TrimSuffix(hn, ".")
		case TypeA:
			if rdlen == 4 {
				ans.Value = net.IP(rdata).String()
			}
		case TypeAAAA:
			if rdlen == 16 {
				ans.Value = net.IP(rdata).String()
			}
		}
		if atype == TypePTR || atype == TypeA || atype == TypeAAAA {
			res.Answers = append(res.Answers, ans)
		}
		off += rdlen
	}
	return res, nil
}

// Query sends one DNS query and returns the parsed result. Network-level
// failures are returned as Result.Err; DNS-level failures (SERVFAIL, REFUSED,
// NXDOMAIN) are returned in Result.Rcode.
func (r *Resolver) Query(name string, qtype uint16) Result {
	start := time.Now()
	id := randomID()
	q := buildQuery(id, name, qtype)
	var lastErr error
	for _, server := range r.Servers {
		conn, err := net.DialTimeout("udp", server, r.Timeout)
		if err != nil {
			lastErr = err
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(r.Timeout))
		if _, err := conn.Write(q); err != nil {
			conn.Close()
			lastErr = err
			continue
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		conn.Close()
		if err != nil {
			lastErr = err
			continue
		}
		res, err := parseResponse(id, buf[:n])
		if err != nil {
			lastErr = err
			continue
		}
		res.Elapsed = time.Since(start)
		return res
	}
	return Result{Err: lastErr, Elapsed: time.Since(start)}
}

// PTRName returns the in-addr.arpa name for an IPv4 address.
func PTRName(ip uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa",
		byte(ip), byte(ip>>8), byte(ip>>16), byte(ip>>24))
}

// LookupPTR performs the reverse lookup and classifies the exact outcome.
// status is one of the rdnsz status codes (defined in package rdnsz; kept as
// plain integers here to avoid an import cycle).
func (r *Resolver) LookupPTR(ip uint32) (status int, hostname string, err error) {
	res := r.Query(PTRName(ip), TypePTR)
	if res.Err != nil {
		if ne, ok := res.Err.(net.Error); ok && ne.Timeout() {
			return 2, "", res.Err // timeout
		}
		return 5, "", res.Err // net_error
	}
	switch res.Rcode {
	case RcodeNoError:
		for _, a := range res.Answers {
			if a.Type == TypePTR && a.Value != "" {
				return 0, a.Value, nil // has_ptr
			}
		}
		return 4, "", nil // noerror_empty
	case RcodeNXDomain:
		return 1, "", nil // nxdomain
	case RcodeServFail:
		return 3, "", nil // servfail
	case RcodeRefused:
		return 6, "", nil // refused
	default:
		return 7, "", nil // other
	}
}

// ForwardConfirm checks FCrDNS: the PTR hostname resolves (A record) back to
// the same IPv4 address.
func (r *Resolver) ForwardConfirm(hostname string, ip uint32) bool {
	res := r.Query(hostname, TypeA)
	if res.Err != nil || res.Rcode != RcodeNoError {
		return false
	}
	want := net.IPv4(byte(ip>>24), byte(ip>>16), byte(ip>>8), byte(ip)).String()
	for _, a := range res.Answers {
		if a.Type == TypeA && a.Value == want {
			return true
		}
	}
	return false
}

// ZoneProbe asks the authoritative zone of a /24 (the in-addr.arpa name of the
// network address) for its SOA/NS record. A single SOA/NS probe can confirm
// that an entire 256-address block is undelegated, replacing 256 individual
// queries with one (zone-aware probing, see the second-crawl update post).
func (r *Resolver) ZoneProbe(network uint32) (delegated bool, err error) {
	name := fmt.Sprintf("%d.%d.%d.in-addr.arpa", byte(network>>8), byte(network>>16), byte(network>>24))
	for _, qt := range []uint16{6 /* SOA */, 2 /* NS */} {
		res := r.Query(name, qt)
		if res.Err != nil {
			return true, res.Err
		}
		if res.Rcode == RcodeNoError && len(res.Answers) > 0 {
			return true, nil
		}
		if res.Rcode == RcodeNXDomain {
			return false, nil
		}
	}
	return true, nil
}

// ReadAll is a tiny helper for tests.
func ReadAll(r io.Reader) ([]byte, error) { return io.ReadAll(r) }
