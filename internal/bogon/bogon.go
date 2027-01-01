// Package bogon enumerates the routable IPv4 space.
//
// The ipapi.is rDNS crawler sweeps all 3,702,258,432 routable IPv4 addresses,
// excluding the IANA special-purpose / bogon ranges (10/8, 127/8, 100.64/10,
// 192.168/16, multicast, ...).
package bogon

type Range struct{ Start, End uint32 }

// reservedRanges returns the IANA special-purpose / bogon ranges.
func reservedRanges() []Range {
	return []Range{
		{0x00000000, 0x00FFFFFF}, // 0.0.0.0/8
		{0x0A000000, 0x0AFFFFFF}, // 10.0.0.0/8
		{0x64400000, 0x647FFFFF}, // 100.64.0.0/10
		{0x7F000000, 0x7FFFFFFF}, // 127.0.0.0/8
		{0xA9FE0000, 0xA9FEFFFF}, // 169.254.0.0/16
		{0xAC100000, 0xAC1FFFFF}, // 172.16.0.0/12
		{0xC0000000, 0xC00000FF}, // 192.0.0.0/24
		{0xC0000200, 0xC00002FF}, // 192.0.2.0/24
		{0xC01FC400, 0xC01FC4FF}, // 192.31.196.0/24
		{0xC034C100, 0xC034C1FF}, // 192.52.193.0/24
		{0xC0586300, 0xC05863FF}, // 192.88.99.0/24
		{0xC0A80000, 0xC0A8FFFF}, // 192.168.0.0/16
		{0xC0AF3000, 0xC0AF30FF}, // 192.175.48.0/24
		{0xC6120000, 0xC613FFFF}, // 198.18.0.0/15
		{0xC6336400, 0xC63364FF}, // 198.51.100.0/24
		{0xCB007100, 0xCB0071FF}, // 203.0.113.0/24
		{0xE0000000, 0xFFFFFFFF}, // 224.0.0.0/4 + 240.0.0.0/4
	}
}

// Ranges returns the routable IPv4 ranges in ascending order.
func Ranges() []Range {
	rs := reservedRanges()
	var out []Range
	var cur uint64 = 0
	for _, r := range rs {
		if cur < uint64(r.Start) {
			out = append(out, Range{uint32(cur), r.Start - 1})
		}
		if uint64(r.End)+1 > cur {
			cur = uint64(r.End) + 1
		}
	}
	if cur <= 0xFFFFFFFF {
		out = append(out, Range{uint32(cur), 0xFFFFFFFF})
	}
	return out
}

// Count returns the number of routable IPv4 addresses (3,702,258,432).
func Count() uint64 {
	var n uint64
	for _, r := range Ranges() {
		n += uint64(r.End) - uint64(r.Start) + 1
	}
	return n
}

// IsBogon reports whether the address is in a reserved range.
func IsBogon(ip uint32) bool {
	for _, r := range reservedRanges() {
		if ip >= r.Start && ip <= r.End {
			return true
		}
	}
	return false
}
