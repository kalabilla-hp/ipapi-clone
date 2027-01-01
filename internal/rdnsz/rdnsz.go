// Package rdnsz implements the ipapi.is .rdnsz reverse-DNS observation format.
//
// Format (as described in "Crawling the complete IPv4 reverse DNS space"):
//   - records are sorted by IPv4 address and delta-encoded as varint
//     differences from the previous address (usually a single byte);
//   - IP templating: a PTR hostname that embeds its own IP address in one of
//     the four common decorations (dashed 1-2-3-4, dotted 1.2.3.4, hex
//     01020304, reversed 4.3.2.1) is stored with a 1-byte marker instead of
//     the embedded IP and reconstructed on read;
//   - records are grouped into blocks of 64K (65536) and every block is
//     independently compressed with zstd, so the file can be streamed and
//     processed in bounded memory without ever being fully decompressed;
//   - every queried address carries its exact DNS status, not only the ones
//     that resolved.
package rdnsz

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
)

const Magic = "RDNSZ\x01"
const BlockRecords = 65536

// DNS observation statuses. The first six are the ones in the published
// status table; refused/other complete the "eight DNS statuses" recorded for
// every routable IPv4 address.
const (
	StatusHasPtr       uint8 = 0
	StatusNXDomain     uint8 = 1
	StatusTimeout      uint8 = 2
	StatusServFail     uint8 = 3
	StatusNoErrorEmpty uint8 = 4
	StatusNetError     uint8 = 5
	StatusRefused      uint8 = 6
	StatusOther        uint8 = 7
)

var StatusNames = [8]string{"has_ptr", "nxdomain", "timeout", "servfail", "noerror_empty", "net_error", "refused", "other"}

func StatusName(s uint8) string {
	if int(s) < len(StatusNames) {
		return StatusNames[s]
	}
	return "other"
}

// StatusFromName maps a status string back to its code.
func StatusFromName(s string) (uint8, bool) {
	for i, n := range StatusNames {
		if n == s {
			return uint8(i), true
		}
	}
	return 0, false
}

// IsTransient reports whether a status is a transient failure (grace policy).
func IsTransient(s uint8) bool {
	return s == StatusTimeout || s == StatusServFail || s == StatusNetError
}

// IsAuthoritativeNegative reports whether the zone authoritatively said "no".
func IsAuthoritativeNegative(s uint8) bool {
	return s == StatusNXDomain || s == StatusNoErrorEmpty
}

// Record is one observation for one IPv4 address.
type Record struct {
	IP       uint32
	Status   uint8
	Hostname string
	FCrDNS   bool
}

// Template markers for embedded IP decorations.
const (
	tmplNone     uint8 = 0
	tmplDashed   uint8 = 1 // 100-34-2-29
	tmplDotted   uint8 = 2 // 100.34.2.29
	tmplHex      uint8 = 3 // 644C021D (8 hex digits)
	tmplReversed uint8 = 4 // 29.2.34.100
)

func ipBytes(ip uint32) (byte, byte, byte, byte) {
	return byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)
}

// ApplyTemplate detects an embedded representation of ip in hostname and
// returns the templated hostname + marker. If several occur, the leftmost
// decoration wins. Only one occurrence is replaced (the first); the marker
// encodes which decoration was used.
func ApplyTemplate(hostname string, ip uint32) (string, uint8) {
	if hostname == "" {
		return hostname, tmplNone
	}
	a, b, c, d := ipBytes(ip)
	decorations := []struct {
		kind uint8
		pat  string
	}{
		{tmplDashed, fmt.Sprintf("%d-%d-%d-%d", a, b, c, d)},
		{tmplDotted, fmt.Sprintf("%d.%d.%d.%d", a, b, c, d)},
		{tmplHex, fmt.Sprintf("%02X%02X%02X%02X", a, b, c, d)},
		{tmplReversed, fmt.Sprintf("%d.%d.%d.%d", d, c, b, a)},
	}
	bestPos := -1
	var bestKind uint8
	var bestPat string
	lower := strings.ToLower(hostname)
	for _, dec := range decorations {
		pat := dec.pat
		pos := strings.Index(lower, strings.ToLower(pat))
		// Hex decoration must not be part of a longer alphanumeric run.
		if dec.kind == tmplHex && pos >= 0 {
			if pos+len(pat) < len(lower) && isAlnum(lower[pos+len(pat)]) {
				continue
			}
			if pos > 0 && isAlnum(lower[pos-1]) {
				continue
			}
		}
		if pos >= 0 && (bestPos == -1 || pos < bestPos) {
			bestPos = pos
			bestKind = dec.kind
			bestPat = hostname[pos : pos+len(pat)]
		}
	}
	if bestPos < 0 {
		return hostname, tmplNone
	}
	// Marker byte is stored separately; replace the matched text with a
	// placeholder byte 0x00 that is reconstructed on decode.
	return hostname[:bestPos] + "\x00" + hostname[bestPos+len(bestPat):], bestKind
}

func isAlnum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// Reconstruct restores the IP into a templated hostname.
func Reconstruct(templated string, kind uint8, ip uint32) string {
	if kind == tmplNone || !strings.Contains(templated, "\x00") {
		return templated
	}
	a, b, c, d := ipBytes(ip)
	var repl string
	switch kind {
	case tmplDashed:
		repl = fmt.Sprintf("%d-%d-%d-%d", a, b, c, d)
	case tmplDotted:
		repl = fmt.Sprintf("%d.%d.%d.%d", a, b, c, d)
	case tmplHex:
		repl = fmt.Sprintf("%02X%02X%02X%02X", a, b, c, d)
	case tmplReversed:
		repl = fmt.Sprintf("%d.%d.%d.%d", d, c, b, a)
	default:
		return strings.ReplaceAll(templated, "\x00", "")
	}
	return strings.Replace(templated, "\x00", repl, 1)
}

func appendUvarint(dst []byte, v uint64) []byte {
	var tmp [10]byte
	n := binary.PutUvarint(tmp[:], v)
	return append(dst, tmp[:n]...)
}

// encodeRecord appends the wire representation of one record to dst.
func encodeRecord(dst []byte, prevIP uint32, rec Record) []byte {
	delta := uint64(rec.IP - prevIP)
	dst = appendUvarint(dst, delta)
	flags := rec.Status & 0x07
	if rec.FCrDNS {
		flags |= 0x08
	}
	if rec.Hostname != "" {
		tmpl, kind := ApplyTemplate(rec.Hostname, rec.IP)
		flags |= (kind & 0x07) << 4
		dst = append(dst, flags)
		dst = appendUvarint(dst, uint64(len(tmpl)))
		dst = append(dst, tmpl...)
	} else {
		dst = append(dst, flags)
		dst = appendUvarint(dst, 0)
	}
	return dst
}

func decodeRecord(r *bufio.Reader, prevIP uint32) (Record, uint32, error) {
	delta, err := binary.ReadUvarint(r)
	if err != nil {
		return Record{}, prevIP, err
	}
	ip := prevIP + uint32(delta)
	flags, err := r.ReadByte()
	if err != nil {
		return Record{}, ip, err
	}
	hlen, err := binary.ReadUvarint(r)
	if err != nil {
		return Record{}, ip, err
	}
	if hlen > 1<<20 {
		return Record{}, ip, errors.New("hostname too long")
	}
	buf := make([]byte, hlen)
	if _, err := io.ReadFull(r, buf); err != nil {
		return Record{}, ip, err
	}
	rec := Record{
		IP:     ip,
		Status: flags & 0x07,
		FCrDNS: flags&0x08 != 0,
	}
	kind := (flags >> 4) & 0x07
	if hlen > 0 {
		rec.Hostname = Reconstruct(string(buf), kind, ip)
	}
	return rec, ip, nil
}

// Writer streams records (sorted by IP) into an .rdnsz file.
type Writer struct {
	w       *bufio.Writer
	enc     *zstd.Encoder
	prevIP  uint32
	block   []Record
	started bool
	count   uint64
}

func NewWriter(w io.Writer) (*Writer, error) {
	if _, err := w.Write([]byte(Magic)); err != nil {
		return nil, err
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, err
	}
	return &Writer{w: bufio.NewWriterSize(w, 1<<20), enc: enc}, nil
}

func (w *Writer) Write(rec Record) error {
	if len(w.block) > 0 && rec.IP <= w.block[len(w.block)-1].IP {
		return fmt.Errorf("records must be strictly sorted by IP: %d after %d", rec.IP, w.block[len(w.block)-1].IP)
	}
	w.block = append(w.block, rec)
	w.count++
	if len(w.block) >= BlockRecords {
		return w.flushBlock()
	}
	return nil
}

func (w *Writer) flushBlock() error {
	if len(w.block) == 0 {
		return nil
	}
	var raw []byte
	prev := uint32(0)
	if w.started {
		prev = w.prevIP
	}
	for _, rec := range w.block {
		raw = encodeRecord(raw, prev, rec)
		prev = rec.IP
	}
	w.prevIP = prev
	w.started = true
	comp := w.enc.EncodeAll(raw, make([]byte, 0, len(raw)/4+64))
	var hdr [8]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(raw)))
	binary.LittleEndian.PutUint32(hdr[4:8], uint32(len(comp)))
	if _, err := w.w.Write(hdr[:]); err != nil {
		return err
	}
	if _, err := w.w.Write(comp); err != nil {
		return err
	}
	w.block = w.block[:0]
	return nil
}

func (w *Writer) Close() error {
	if err := w.flushBlock(); err != nil {
		return err
	}
	w.enc.Close()
	return w.w.Flush()
}

func (w *Writer) Count() uint64 { return w.count }

// Reader streams records back out of an .rdnsz file, block by block.
type Reader struct {
	r       *bufio.Reader
	dec     *zstd.Decoder
	records []Record
	idx     int
	prevIP  uint32
	eof     bool
}

func NewReader(r io.Reader) (*Reader, error) {
	br := bufio.NewReaderSize(r, 1<<20)
	magic := make([]byte, len(Magic))
	if _, err := io.ReadFull(br, magic); err != nil {
		return nil, err
	}
	if string(magic) != Magic {
		return nil, fmt.Errorf("not an rdnsz file (bad magic %q)", magic)
	}
	dec, err := zstd.NewReader(nil)
	if err != nil {
		return nil, err
	}
	return &Reader{r: br, dec: dec}, nil
}

func (rd *Reader) loadBlock() error {
	if rd.eof {
		return io.EOF
	}
	var hdr [8]byte
	_, err := io.ReadFull(rd.r, hdr[:])
	if err == io.EOF {
		rd.eof = true
		return io.EOF
	}
	if err != nil {
		return err
	}
	rawLen := binary.LittleEndian.Uint32(hdr[0:4])
	compLen := binary.LittleEndian.Uint32(hdr[4:8])
	if rawLen > 512<<20 || compLen > 512<<20 {
		return errors.New("corrupt block header")
	}
	comp := make([]byte, compLen)
	if _, err := io.ReadFull(rd.r, comp); err != nil {
		return err
	}
	raw, err := rd.dec.DecodeAll(comp, make([]byte, 0, rawLen))
	if err != nil {
		return err
	}
	br := bufio.NewReaderSize(strings.NewReader(string(raw)), 1<<16)
	recs := make([]Record, 0, BlockRecords)
	prev := rd.prevIP
	for {
		rec, newPrev, err := decodeRecord(br, prev)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		prev = newPrev
		recs = append(recs, rec)
	}
	rd.prevIP = prev
	rd.records = recs
	rd.idx = 0
	return nil
}

// Next returns the next record or io.EOF.
func (rd *Reader) Next() (Record, error) {
	if rd.idx >= len(rd.records) {
		if err := rd.loadBlock(); err != nil {
			return Record{}, err
		}
		if rd.idx >= len(rd.records) {
			return Record{}, io.EOF
		}
	}
	rec := rd.records[rd.idx]
	rd.idx++
	return rec, nil
}

// Close releases decoder resources.
func (rd *Reader) Close() error {
	if rd.dec != nil {
		rd.dec.Close()
	}
	return nil
}

// ParseIP parses a dotted quad into uint32.
func ParseIP(s string) (uint32, error) {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 4 {
		return 0, fmt.Errorf("invalid IPv4 %q", s)
	}
	var ip uint32
	for _, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 255 {
			return 0, fmt.Errorf("invalid IPv4 %q", s)
		}
		ip = ip<<8 | uint32(v)
	}
	return ip, nil
}

// FormatIP formats a uint32 as a dotted quad.
func FormatIP(ip uint32) string {
	a, b, c, d := ipBytes(ip)
	return fmt.Sprintf("%d.%d.%d.%d", a, b, c, d)
}
