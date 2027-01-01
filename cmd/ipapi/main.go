// ipapi is the ipapi-clone HTTP API server.
//
// It serves the ipapi.is-compatible response documented at
// https://ipapi.is/developers.html from the local ipdb SQLite database:
//
//	GET  /?q=32.43.11.44[&key=...]
//	GET  /?q=AS15169&key=...
//	GET  /?whois=104.16.0.0
//	POST / {"ips": ["8.8.8.8", "AS15169"], ...}
//	GET  /json|csv|text|html?q=...
//
// Keyless requests get the short anonymous response (ownership, hostname and
// location only) with a daily limit per client address; keyed requests get the
// complete response, bulk lookups and ASN queries.
package main

import (
	"compress/gzip"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"

	"github.com/kalabilla-hp/ipapi-clone/internal/rdnsz"
	_ "modernc.org/sqlite"
)

type countryInfo struct {
	Name         string  `json:"name"`
	Official     string  `json:"official"`
	Continent    string  `json:"continent"`
	CallingCode  string  `json:"calling_code"`
	CurrencyCode string  `json:"currency_code"`
	IsEUMember   bool    `json:"is_eu_member"`
	Capital      string  `json:"capital"`
	Lat          float64 `json:"lat"`
	Lon          float64 `json:"lon"`
	Timezone     string  `json:"timezone"`
}

type server struct {
	db          *sql.DB
	countries   map[string]countryInfo
	rdnsMem     map[uint32]string
	rdnsFC      map[uint32]bool
	keys        map[string]bool // static keys from -keys / IPAPI_KEYS
	mu          sync.Mutex
	usage       map[string]*usageCounter
	keylessLim  int
	keyedLim    int
	totalAbuse  int
}

type usageCounter struct {
	Day   string
	Count int
}

func main() {
	dbPath := flag.String("db", "data/ipdb.sqlite", "path to ipdb.sqlite (or .sqlite.gz)")
	listen := flag.String("listen", ":3899", "listen address")
	metaPath := flag.String("country-meta", "data/country_meta.json", "country metadata JSON")
	rdnsDir := flag.String("rdns-dir", "", "optional directory of .rdnsz shards loaded into memory")
	keysFlag := flag.String("keys", "", "comma separated static API keys")
	keylessLim := flag.Int("keyless-limit", 30, "keyless lookups per IP and UTC day")
	keyedLim := flag.Int("keyed-limit", 1000, "default keyed lookups per day")
	flag.Parse()

	path, cleanup, err := prepareDB(*dbPath)
	if err != nil {
		log.Fatal(err)
	}
	defer cleanup()
	db, err := sql.Open("sqlite", path)
	if err != nil {
		log.Fatal(err)
	}
	db.SetMaxOpenConns(8)
	if err := ensureTables(db); err != nil {
		log.Fatal(err)
	}

	s := &server{
		db: db, countries: map[string]countryInfo{}, rdnsMem: map[uint32]string{}, rdnsFC: map[uint32]bool{},
		keys: map[string]bool{}, usage: map[string]*usageCounter{}, keylessLim: *keylessLim, keyedLim: *keyedLim,
	}
	if b, err := os.ReadFile(*metaPath); err == nil {
		_ = json.Unmarshal(b, &s.countries)
	} else {
		log.Printf("warning: country meta %s: %v", *metaPath, err)
	}
	for _, k := range strings.Split(*keysFlag, ",") {
		if k = strings.TrimSpace(k); k != "" {
			s.keys[k] = true
		}
	}
	for _, k := range strings.Split(os.Getenv("IPAPI_KEYS"), ",") {
		if k = strings.TrimSpace(k); k != "" {
			s.keys[k] = true
		}
	}
	if *rdnsDir != "" {
		s.loadRdnsDir(*rdnsDir)
	}
	if err := db.QueryRow("SELECT value FROM meta WHERE key='abuser_total_sources'").Scan(&s.totalAbuse); err != nil {
		s.totalAbuse = 13
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handle)
	log.Printf("ipapi-clone listening on %s (db=%s, countries=%d, rdns_mem=%d)", *listen, *dbPath, len(s.countries), len(s.rdnsMem))
	log.Fatal(http.ListenAndServe(*listen, cors(mux)))
}

func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, X-API-Key, Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func prepareDB(p string) (string, func(), error) {
	if _, err := os.Stat(p); err == nil {
		return p, func() {}, nil
	}
	if strings.HasSuffix(p, ".gz") {
		if _, err := os.Stat(p); err == nil {
			f, err := os.Open(p)
			if err != nil {
				return "", func() {}, err
			}
			defer f.Close()
			gz, err := gzip.NewReader(f)
			if err != nil {
				return "", func() {}, err
			}
			tmp, err := os.CreateTemp("", "ipdb-*.sqlite")
			if err != nil {
				return "", func() {}, err
			}
			if _, err := io.Copy(tmp, gz); err != nil {
				tmp.Close()
				return "", func() {}, err
			}
			tmp.Close()
			return tmp.Name(), func() { os.Remove(tmp.Name()) }, nil
		}
	}
	return "", func() {}, fmt.Errorf("database %s not found", p)
}

func ensureTables(db *sql.DB) error {
	_, err := db.Exec(`
CREATE TABLE IF NOT EXISTS api_keys(key TEXT PRIMARY KEY, name TEXT, daily_limit INTEGER DEFAULT 1000, disabled INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS crawlers(start INTEGER, end INTEGER, name TEXT, source TEXT, PRIMARY KEY(start,end,name));
CREATE TABLE IF NOT EXISTS cloud_ranges_v6(start TEXT, end TEXT, provider TEXT, domain TEXT, region TEXT, service TEXT, extra TEXT, source TEXT);
CREATE TABLE IF NOT EXISTS rdns(ip INTEGER PRIMARY KEY, status TEXT, hostname TEXT, fcrdns INTEGER, first_seen INTEGER, last_seen INTEGER);
CREATE TABLE IF NOT EXISTS rdns_anonymizer_ips(ip INTEGER PRIMARY KEY, rule TEXT, kind TEXT, ts INTEGER);
CREATE TABLE IF NOT EXISTS proxy_ranges(start INTEGER, end INTEGER, feed TEXT);
CREATE TABLE IF NOT EXISTS abuse_intervals(start INTEGER PRIMARY KEY, end INTEGER, sources INTEGER, feeds TEXT);
CREATE TABLE IF NOT EXISTS tor_exits(ip INTEGER PRIMARY KEY, last_seen INTEGER, nickname TEXT, country TEXT, as_name TEXT, is_exit INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS vpn_exits(start INTEGER, end INTEGER, service TEXT, url TEXT, type TEXT, last_seen INTEGER, region TEXT, country_code TEXT, city TEXT, lat REAL, lon REAL, hostname TEXT);
CREATE TABLE IF NOT EXISTS geo_networks(start INTEGER, end INTEGER, country_code TEXT, region TEXT, city TEXT, lat REAL, lon REAL, granularity TEXT, tier TEXT, weight REAL, ip_count INTEGER, rule TEXT, accuracy TEXT);
CREATE TABLE IF NOT EXISTS rdnz_rules(rule TEXT PRIMARY KEY, kind TEXT, suffix TEXT, target_country TEXT, target_region TEXT, target_city TEXT, lat REAL, lon REAL, ip_count INTEGER, purity REAL, promoted INTEGER, created INTEGER);
`)
	return err
}

func (s *server) loadRdnsDir(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		log.Printf("rdns-dir: %v", err)
		return
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".rdnsz") {
			continue
		}
		f, err := os.Open(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		rd, err := rdnsz.NewReader(f)
		if err != nil {
			f.Close()
			continue
		}
		for {
			rec, err := rd.Next()
			if err != nil {
				break
			}
			if rec.Status == rdnsz.StatusHasPtr && rec.Hostname != "" {
				s.rdnsMem[rec.IP] = rec.Hostname
				s.rdnsFC[rec.IP] = rec.FCrDNS
			}
		}
		rd.Close()
		f.Close()
	}
}

func ipv4ToUint(ip net.IP) uint32 {
	v4 := ip.To4()
	return uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])
}

func uintToIP(n uint32) string {
	return fmt.Sprintf("%d.%d.%d.%d", byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
}

func isBogonV4(n uint32) bool {
	ranges := [][2]uint32{
		{0x00000000, 0x00FFFFFF}, {0x0A000000, 0x0AFFFFFF}, {0x64400000, 0x647FFFFF},
		{0x7F000000, 0x7FFFFFFF}, {0xA9FE0000, 0xA9FEFFFF}, {0xAC100000, 0xAC1FFFFF},
		{0xC0000000, 0xC00000FF}, {0xC0000200, 0xC00002FF}, {0xC01FC400, 0xC01FC4FF},
		{0xC034C100, 0xC034C1FF}, {0xC0586300, 0xC05863FF}, {0xC0A80000, 0xC0A8FFFF},
		{0xC0AF3000, 0xC0AF30FF}, {0xC6120000, 0xC613FFFF}, {0xC6336400, 0xC63364FF},
		{0xCB007100, 0xCB0071FF}, {0xE0000000, 0xFFFFFFFF},
	}
	for _, r := range ranges {
		if n >= r[0] && n <= r[1] {
			return true
		}
	}
	return false
}

func isBogonIP(ip net.IP) bool {
	if v4 := ip.To4(); v4 != nil {
		return isBogonV4(ipv4ToUint(v4))
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() ||
		ip.IsUnspecified() || !ip.IsGlobalUnicast()
}

type whoisRec struct {
	Start, End                                      uint32
	RIR, Netname, Name, Domain, Country, OrgHandle  string
	AbuseEmail, AbuseName, AbuseAddr, AbusePhone    string
	Created, Updated, Raw, Source                   string
	Type                                            string
	AbuserScore                                     float64
	AbuserLabel                                     string
}

func (s *server) lookupWhois(ip uint32) *whoisRec {
	row := s.db.QueryRow(`SELECT start,end,COALESCE(rir,''),COALESCE(netname,''),COALESCE(name,''),COALESCE(domain,''),
		COALESCE(country,''),COALESCE(org_handle,''),COALESCE(abuse_email,''),COALESCE(abuse_name,''),
		COALESCE(abuse_address,''),COALESCE(abuse_phone,''),COALESCE(created,''),COALESCE(updated,''),
		COALESCE(raw,''),COALESCE(source,''),COALESCE(type,''),COALESCE(abuser_score,0),COALESCE(abuser_label,'')
		FROM whois_v4 WHERE start<=? AND end>=? ORDER BY (end-start) ASC LIMIT 1`, ip, ip)
	var r whoisRec
	err := row.Scan(&r.Start, &r.End, &r.RIR, &r.Netname, &r.Name, &r.Domain, &r.Country, &r.OrgHandle,
		&r.AbuseEmail, &r.AbuseName, &r.AbuseAddr, &r.AbusePhone, &r.Created, &r.Updated, &r.Raw, &r.Source,
		&r.Type, &r.AbuserScore, &r.AbuserLabel)
	if err != nil {
		return nil
	}
	return &r
}

func (s *server) lookupAllWhois(ip uint32) []whoisRec {
	rows, err := s.db.Query(`SELECT start,end,COALESCE(rir,''),COALESCE(netname,''),COALESCE(name,''),COALESCE(domain,''),
		COALESCE(country,''),COALESCE(org_handle,''),COALESCE(abuse_email,''),COALESCE(abuse_name,''),
		COALESCE(abuse_address,''),COALESCE(abuse_phone,''),COALESCE(created,''),COALESCE(updated,''),
		COALESCE(raw,''),COALESCE(source,''),COALESCE(type,''),COALESCE(abuser_score,0),COALESCE(abuser_label,'')
		FROM whois_v4 WHERE start<=? AND end>=? ORDER BY (end-start) ASC`, ip, ip)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []whoisRec
	for rows.Next() {
		var r whoisRec
		if err := rows.Scan(&r.Start, &r.End, &r.RIR, &r.Netname, &r.Name, &r.Domain, &r.Country, &r.OrgHandle,
			&r.AbuseEmail, &r.AbuseName, &r.AbuseAddr, &r.AbusePhone, &r.Created, &r.Updated, &r.Raw, &r.Source,
			&r.Type, &r.AbuserScore, &r.AbuserLabel); err == nil {
			out = append(out, r)
		}
	}
	return out
}

type bgpRec struct {
	Prefix string
	ASN    int64
}

func (s *server) lookupBGP(ip uint32) *bgpRec {
	var b bgpRec
	err := s.db.QueryRow(`SELECT prefix, asn FROM bgp_v4 WHERE start<=? AND end>=? ORDER BY (end-start) ASC LIMIT 1`, ip, ip).
		Scan(&b.Prefix, &b.ASN)
	if err != nil {
		return nil
	}
	return &b
}

type asnRec struct {
	ASN                                     int64
	Org, Descr, Country, RIR, Abuse, Domain string
	Type, Created, Updated                  string
	Active                                  bool
	AbuserScore                             float64
	AbuserLabel                             string
}

func (s *server) lookupASN(asn int64) *asnRec {
	var a asnRec
	var active int
	var score sql.NullFloat64
	err := s.db.QueryRow(`SELECT asn,COALESCE(org,''),COALESCE(descr,''),COALESCE(country,''),COALESCE(rir,''),
		COALESCE(abuse,''),COALESCE(domain,''),COALESCE(type,''),COALESCE(created,''),COALESCE(updated,''),
		COALESCE(active,0),abuser_score,COALESCE(abuser_label,'') FROM asn WHERE asn=?`, asn).
		Scan(&a.ASN, &a.Org, &a.Descr, &a.Country, &a.RIR, &a.Abuse, &a.Domain, &a.Type, &a.Created,
			&a.Updated, &active, &score, &a.AbuserLabel)
	if err != nil {
		return nil
	}
	a.Active = active != 0
	if score.Valid {
		a.AbuserScore = score.Float64
	}
	return &a
}

type cloudRec struct {
	Start, End                         uint32
	Provider, Domain, Region, Service  string
	Extra                              map[string]any
	Source                             string
}

func (s *server) lookupCloud(ip uint32) *cloudRec {
	var c cloudRec
	var extra, source string
	err := s.db.QueryRow(`SELECT start,end,provider,COALESCE(domain,''),COALESCE(region,''),COALESCE(service,''),COALESCE(extra,'{}'),COALESCE(source,'')
		FROM cloud_ranges WHERE start<=? AND end>=? ORDER BY (end-start) ASC LIMIT 1`, ip, ip).
		Scan(&c.Start, &c.End, &c.Provider, &c.Domain, &c.Region, &c.Service, &extra, &source)
	if err != nil {
		return nil
	}
	c.Extra = map[string]any{}
	_ = json.Unmarshal([]byte(extra), &c.Extra)
	c.Source = source
	return &c
}

func (s *server) lookupHosting(ip uint32) (provider, domain string, start, end uint32) {
	var st, en uint32
	err := s.db.QueryRow(`SELECT start,end,provider,COALESCE(domain,'') FROM hosting_ranges WHERE start<=? AND end>=? ORDER BY (end-start) ASC LIMIT 1`, ip, ip).
		Scan(&st, &en, &provider, &domain)
	if err != nil {
		return "", "", 0, 0
	}
	return provider, domain, st, en
}

type geoRec struct {
	CountryCode, Region, City, Granularity, Tier, Accuracy, Rule string
	Lat, Lon                                                     float64
	Weight                                                       float64
}

func (s *server) lookupGeo(ip uint32) *geoRec {
	var g geoRec
	var lat, lon sql.NullFloat64
	err := s.db.QueryRow(`SELECT COALESCE(country_code,''),COALESCE(region,''),COALESCE(city,''),lat,lon,
		COALESCE(granularity,''),COALESCE(tier,''),COALESCE(weight,0),COALESCE(accuracy,'LOW'),COALESCE(rule,'')
		FROM geo_networks WHERE start<=? AND end>=? ORDER BY weight DESC, (end-start) ASC LIMIT 1`, ip, ip).
		Scan(&g.CountryCode, &g.Region, &g.City, &lat, &lon, &g.Granularity, &g.Tier, &g.Weight, &g.Accuracy, &g.Rule)
	if err != nil {
		return nil
	}
	if lat.Valid {
		g.Lat = lat.Float64
	}
	if lon.Valid {
		g.Lon = lon.Float64
	}
	return &g
}

func (s *server) lookupHostname(ip uint32) (string, bool) {
	if h, ok := s.rdnsMem[ip]; ok {
		return h, s.rdnsFC[ip]
	}
	var h sql.NullString
	var fc int
	if err := s.db.QueryRow("SELECT hostname, COALESCE(fcrdns,0) FROM rdns WHERE ip=?", ip).Scan(&h, &fc); err == nil {
		if h.Valid {
			return h.String, fc != 0
		}
	}
	return "", false
}

func (s *server) lookupAbuse(ip uint32) (sources int, feeds string, ok bool) {
	err := s.db.QueryRow("SELECT sources, COALESCE(feeds,'') FROM abuse_intervals WHERE start<=? AND end>=? ORDER BY (end-start) ASC LIMIT 1", ip, ip).
		Scan(&sources, &feeds)
	if err != nil {
		return 0, "", false
	}
	return sources, feeds, true
}

func (s *server) lookupTor(ip uint32) (isExit bool, ok bool) {
	var ex int
	if err := s.db.QueryRow("SELECT COALESCE(is_exit,0) FROM tor_exits WHERE ip=?", ip).Scan(&ex); err != nil {
		return false, false
	}
	return ex != 0, true
}

type vpnRec struct {
	Start, End                              uint32
	Service, URL, Type, Region, Country     string
	City, Hostname                          string
	LastSeen                                int64
	Lat, Lon                                sql.NullFloat64
}

func (s *server) lookupVPN(ip uint32) *vpnRec {
	var v vpnRec
	err := s.db.QueryRow(`SELECT start,end,service,COALESCE(url,''),COALESCE(type,''),COALESCE(last_seen,0),
		COALESCE(region,''),COALESCE(country_code,''),COALESCE(city,''),lat,lon,COALESCE(hostname,'')
		FROM vpn_exits WHERE start<=? AND end>=? ORDER BY (end-start) ASC LIMIT 1`, ip, ip).
		Scan(&v.Start, &v.End, &v.Service, &v.URL, &v.Type, &v.LastSeen, &v.Region, &v.Country, &v.City, &v.Lat, &v.Lon, &v.Hostname)
	if err != nil {
		return nil
	}
	return &v
}

func (s *server) lookupProxy(ip uint32) bool {
	var x int
	return s.db.QueryRow("SELECT 1 FROM proxy_ranges WHERE start<=? AND end>=? LIMIT 1", ip, ip).Scan(&x) == nil
}

func (s *server) lookupAnonymizerRule(ip uint32) (rule, kind string, ok bool) {
	if err := s.db.QueryRow("SELECT rule, COALESCE(kind,'') FROM rdns_anonymizer_ips WHERE ip=?", ip).Scan(&rule, &kind); err == nil {
		return rule, kind, true
	}
	return "", "", false
}

func (s *server) lookupCrawler(ip uint32, hostname string) any {
	var name string
	if err := s.db.QueryRow("SELECT name FROM crawlers WHERE start<=? AND end>=? LIMIT 1", ip, ip).Scan(&name); err == nil {
		return name
	}
	h := strings.ToLower(hostname)
	crawlerSuffixes := []struct{ suffix, name string }{
		{"googlebot.com", "GoogleBot"}, {"google.com", "GoogleBot"}, {"search.msn.com", "BingBot"},
		{"applebot.apple.com", "AppleBot"}, {"baidu.com", "BaiduSpider"}, {"baidu.jp", "BaiduSpider"},
		{"yandex.ru", "YandexBot"}, {"yandex.net", "YandexBot"}, {"yandex.com", "YandexBot"},
		{"ahrefs.com", "AhrefsBot"}, {"semrush.com", "SemrushBot"}, {"duckduckgo.com", "DuckDuckGoBot"},
		{"petalsearch.com", "PetalBot"}, {"bytespider.com", "ByteSpider"}, {"bytedance.com", "ByteSpider"},
		{"amazonbot.amazon", "AmazonBot"}, {"facebook.com", "FacebookBot"}, {"twitter.com", "TwitterBot"},
		{"uptimerobot.com", "UptimeRobot"}, {"stripe.com", "StripeWebhook"}, {"openai.com", "ChatGPTUser"},
		{"anthropic.com", "ClaudeBot"}, {"claude.ai", "ClaudeBot"},
	}
	for _, c := range crawlerSuffixes {
		if strings.HasSuffix(h, "."+c.suffix) || h == c.suffix {
			return c.name
		}
	}
	return false
}

var mobileHints = []string{"mobile", "wireless", "cellular", "mobility", "t-mobile", "vodafone", "airtel", "jio",
	"verizon wireless", "at&t mobility", "orange mobile", "telekom mobile", "sprint", "telcel", "claro",
	"movistar", "o2 ", "three", "telefonica moviles", "china mobile", "china unicom", "docomo", "softbank",
	"kddi", "sk telecom", "kt corp", "lg uplus", "etisalat", "zain", "mtn", "safaricom", "globe telecom",
	"smart communications", "turkcell", "telia mobile", "tele2", "lycamobile", "giffgaff"}

func looksMobile(name string) bool {
	n := strings.ToLower(name)
	for _, m := range mobileHints {
		if strings.Contains(n, m) {
			return true
		}
	}
	return false
}

func egressFromOrg(name string) (typ, provider string, ok bool) {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "zscaler"):
		return "secure_web_gateway", "Zscaler", true
	case strings.Contains(n, "netskope"):
		return "secure_web_gateway", "Netskope", true
	case strings.Contains(n, "forcepoint"):
		return "secure_web_gateway", "Forcepoint", true
	case strings.Contains(n, "cato networks"):
		return "secure_web_gateway", "Cato Networks", true
	case strings.Contains(n, "cisco umbrella") || strings.Contains(n, "opendns"):
		return "secure_web_gateway", "Cisco Umbrella", true
	case strings.Contains(n, "icloud private relay") || strings.Contains(n, "private relay"):
		return "private_relay", "iCloud Private Relay", true
	case strings.Contains(n, "cloudflare warp") || strings.Contains(n, "cloudflare"):
		if strings.Contains(n, "warp") {
			return "private_relay", "Cloudflare WARP", true
		}
	case strings.Contains(n, "starlink") || strings.Contains(n, "space exploration"):
		return "satellite", "Starlink", true
	case strings.Contains(n, "viasat"):
		return "satellite", "Viasat", true
	case strings.Contains(n, "hughesnet") || strings.Contains(n, "hughes network"):
		return "satellite", "HughesNet", true
	case strings.Contains(n, "inmarsat"):
		return "satellite", "Inmarsat", true
	case strings.Contains(n, "proofpoint"):
		return "email_gateway", "Proofpoint", true
	case strings.Contains(n, "mimecast"):
		return "email_gateway", "Mimecast", true
	case strings.Contains(n, "barracuda"):
		return "email_gateway", "Barracuda", true
	case strings.Contains(n, "google public dns") || strings.Contains(n, "google"):
		if strings.Contains(n, "dns") {
			return "dns_resolver", "Google Public DNS", true
		}
	}
	return "", "", false
}

func (s *server) countryMeta(cc string) countryInfo {
	cc = strings.ToUpper(cc)
	if c, ok := s.countries[cc]; ok {
		return c
	}
	return countryInfo{}
}

func isAnycastDNS(ip uint32) bool {
	switch ip {
	case 0x01010101, 0x01000001, 0x08080808, 0x08080404, 0x09090909, 0x0909090A,
		0xD043DEEE, 0xD043DEDE, 0x4A7D7677, 0xC0000200:
		return true
	}
	return false
}

// ---------------------------------------------------------------------------
// Lookup response assembly
// ---------------------------------------------------------------------------

func (s *server) lookup(q string, keyed bool, pretty bool, geolocMeta bool, allCompanies bool) (map[string]any, string, int) {
	start := time.Now()
	if strings.HasPrefix(strings.ToUpper(q), "AS") && !strings.Contains(q, ".") {
		if !keyed {
			return errorJSON("API key required for ASN queries", "ERR_FORBIDDEN_API_KEY_REQUIRED", 403, start), "", 403
		}
		return s.lookupASNResponse(q, start)
	}
	ip := net.ParseIP(strings.TrimSpace(q))
	if ip == nil {
		return errorJSON("Invalid IP Address or AS Number", "ERR_INVALID_IP_OR_ASN", 400, start), "", 400
	}
	if v4 := ip.To4(); v4 != nil {
		return s.lookupV4(ipv4ToUint(v4), keyed, geolocMeta, allCompanies, start), "", 200
	}
	return s.lookupV6(ip, keyed, start), "", 200
}

func elapsed(start time.Time) float64 {
	return math.Round(float64(time.Since(start).Microseconds())/10.0) / 100.0
}

func errorJSON(msg, code string, status int, start time.Time) map[string]any {
	return map[string]any{"error": msg, "error_code": code, "elapsed_ms": elapsed(start)}
}

func (s *server) lookupV6(ip net.IP, keyed bool, start time.Time) map[string]any {
	resp := map[string]any{
		"ip": ip.String(), "rir": nil, "hostname": nil, "is_bogon": isBogonIP(ip),
		"is_mobile": false, "is_satellite": false, "is_anycast": false, "is_crawler": false,
		"is_datacenter": false, "is_tor": false, "is_proxy": false, "is_vpn": false, "is_abuser": false,
		"company": nil, "location": nil,
	}
	if keyed {
		resp["elapsed_ms"] = elapsed(start)
	} else {
		resp["docs"] = "https://ipapi.is/free-tier.html?ref=api"
	}
	return resp
}

func (s *server) lookupV4(ip uint32, keyed bool, geolocMeta bool, allCompanies bool, start time.Time) map[string]any {
	hostname, _ := s.lookupHostname(ip)
	bogon := isBogonV4(ip)
	w := s.lookupWhois(ip)
	bgp := s.lookupBGP(ip)
	var asn *asnRec
	if bgp != nil {
		asn = s.lookupASN(bgp.ASN)
	}
	cloud := s.lookupCloud(ip)
	hostProv, hostDom, hostStart, hostEnd := s.lookupHosting(ip)
	geo := s.lookupGeo(ip)
	abuseSources, _, isAbuser := s.lookupAbuse(ip)
	_, isTor := s.lookupTor(ip)
	vpn := s.lookupVPN(ip)
	anonRule, anonKind, isAnon := s.lookupAnonymizerRule(ip)
	isProxy := s.lookupProxy(ip)
	crawler := s.lookupCrawler(ip, hostname)

	// Organisation name for egress/mobile classification
	orgName := ""
	if w != nil {
		orgName = w.Name
	}
	if asn != nil && orgName == "" {
		orgName = asn.Org
	}
	if cloud != nil && orgName == "" {
		orgName = cloud.Provider
	}
	egressType, egressProv, hasEgress := egressFromOrg(orgName)
	if cloud != nil && !hasEgress {
		egressType, egressProv, hasEgress = egressFromOrg(cloud.Provider)
	}
	isSatellite := hasEgress && egressType == "satellite"
	isMobile := !isSatellite && looksMobile(orgName)
	if isAnycastDNS(ip) && !hasEgress {
		switch ip {
		case 0x08080808, 0x08080404:
			egressType, egressProv, hasEgress = "dns_resolver", "Google Public DNS", true
		case 0x01010101, 0x01000001:
			egressType, egressProv, hasEgress = "dns_resolver", "Cloudflare", true
		case 0x09090909, 0x0909090A:
			egressType, egressProv, hasEgress = "dns_resolver", "Quad9", true
		case 0xD043DEEE, 0xD043DEDE:
			egressType, egressProv, hasEgress = "dns_resolver", "Cisco OpenDNS", true
		}
	}
	isAnycast := isAnycastDNS(ip) || (cloud != nil && (cloud.Provider == "Cloudflare" || cloud.Provider == "Amazon AWS" && cloud.Service == "CLOUDFRONT" || cloud.Provider == "Google Cloud" && cloud.Service == "Google Cloud"))
	if cloud != nil && cloud.Service == "CLOUDFRONT" {
		isAnycast = true
	}
	isDatacenter := cloud != nil || hostProv != "" || (w != nil && w.Type == "hosting") || (asn != nil && asn.Type == "hosting")
	if hasEgress && (egressType == "secure_web_gateway" || egressType == "satellite") {
		isDatacenter = false
	}
	if hasEgress && egressType == "private_relay" {
		isDatacenter = true
	}
	isVPN := vpn != nil || isAnon

	// location
	var location map[string]any
	countryCC := ""
	lat, lon := 0.0, 0.0
	city, state, acc := "", "", ""
	if geo != nil {
		countryCC = geo.CountryCode
		city = geo.City
		state = geo.Region
		lat, lon = geo.Lat, geo.Lon
		acc = geo.Accuracy
		if acc == "" {
			acc = "LOW"
		}
	}
	if countryCC == "" && w != nil && len(w.Country) == 2 {
		countryCC = strings.ToUpper(w.Country)
	}
	if countryCC != "" && len(countryCC) == 2 {
		cm := s.countryMeta(countryCC)
		if geo == nil || geo.Granularity != "city" {
			if lat == 0 && lon == 0 {
				lat, lon = cm.Lat, cm.Lon
			}
		}
		if acc == "" {
			if geo != nil && geo.Granularity == "city" {
				acc = "MEDIUM"
			} else {
				acc = "LOW"
			}
		}
		loc := map[string]any{
			"is_eu_member": cm.IsEUMember, "calling_code": cm.CallingCode, "currency_code": cm.CurrencyCode,
			"continent": cm.Continent, "country": cm.Name, "country_code": strings.ToUpper(countryCC),
			"state": state, "city": city, "latitude": lat, "longitude": lon, "zip": "",
			"accuracy": acc,
		}
		if cm.Timezone != "" {
			loc["timezone"] = cm.Timezone
			if zone, err := time.LoadLocation(cm.Timezone); err == nil {
				now := time.Now().In(zone)
				_, off := now.Zone()
				sign := "+"
				if off < 0 {
					sign = "-"
					off = -off
				}
				loc["local_time"] = now.Format(time.RFC3339)
				loc["local_time_unix"] = now.Unix()
				loc["is_dst"] = now.IsDST()
				loc["utcoffset"] = fmt.Sprintf("%s%02d:%02d", sign, off/3600, (off%3600)/60)
			}
		}
		if geolocMeta {
			loc["geofeed"] = []string{}
		}
		location = loc
	}

	// --- keyless short response
	if !keyed {
		resp := map[string]any{
			"ip": uintToIP(ip), "hostname": nil, "is_bogon": bogon,
		}
		if hostname != "" {
			resp["hostname"] = hostname
		}
		if w != nil && w.Name != "" {
			resp["company"] = w.Name
		} else {
			resp["company"] = nil
		}
		if asn != nil {
			label := asn.Org
			if label == "" {
				label = asn.Descr
			}
			resp["asn"] = fmt.Sprintf("AS%d %s", asn.ASN, label)
		} else {
			resp["asn"] = nil
		}
		if location != nil {
			resp["city"] = location["city"]
			resp["region"] = location["state"]
			resp["country"] = location["country"]
			resp["lat"] = location["latitude"]
			resp["lon"] = location["longitude"]
			resp["timezone"] = location["timezone"]
		} else {
			resp["city"], resp["region"], resp["country"], resp["lat"], resp["lon"], resp["timezone"] = nil, nil, nil, nil, nil, nil
		}
		resp["docs"] = "https://ipapi.is/free-tier.html?ref=api"
		return resp
	}

	// --- full keyed response
	rir := any(nil)
	if w != nil && w.RIR != "" {
		rir = w.RIR
	}
	resp := map[string]any{
		"ip": uintToIP(ip), "rir": rir, "hostname": nil,
		"is_bogon": bogon, "is_mobile": isMobile, "is_satellite": isSatellite, "is_anycast": isAnycast,
		"is_crawler": crawler, "is_datacenter": isDatacenter, "is_tor": isTor, "is_proxy": isProxy,
		"is_vpn": isVPN, "is_abuser": isAbuser,
		"company": nil, "location": location,
	}
	if hostname != "" {
		resp["hostname"] = hostname
	}
	if bogon {
		resp["elapsed_ms"] = elapsed(start)
		return resp
	}
	if hasEgress {
		resp["egress_service"] = map[string]any{"type": egressType, "provider": egressProv}
	}
	if isAbuser {
		resp["abuser"] = map[string]any{"source_count": abuseSources, "total_sources": s.totalAbuse}
	}
	if isDatacenter {
		dc := map[string]any{}
		if cloud != nil {
			dc["datacenter"] = cloud.Provider
			if cloud.Domain != "" {
				dc["domain"] = cloud.Domain
			}
			dc["network"] = uintToIP(cloud.Start) + " - " + uintToIP(cloud.End)
			switch cloud.Provider {
			case "Amazon AWS":
				dc["region"] = cloud.Region
				dc["service"] = cloud.Service
				if v, ok := cloud.Extra["network_border_group"]; ok {
					dc["network_border_group"] = v
				}
			case "Microsoft Azure":
				dc["platform"] = cloud.Extra["platform"]
				dc["systemService"] = cloud.Service
				dc["region"] = cloud.Region
				dc["regionId"] = cloud.Extra["regionId"]
				dc["scope"] = cloud.Extra["scope"]
			default:
				if cloud.Region != "" {
					dc["region"] = cloud.Region
				}
				if cloud.Service != "" {
					dc["service"] = cloud.Service
				}
			}
		} else if hostProv != "" {
			dc["datacenter"] = hostProv
			if hostDom != "" {
				dc["domain"] = hostDom
			}
			dc["network"] = uintToIP(hostStart) + " - " + uintToIP(hostEnd)
		} else if w != nil {
			dc["datacenter"] = w.Name
			dc["network"] = uintToIP(w.Start) + " - " + uintToIP(w.End)
		} else if asn != nil {
			dc["datacenter"] = asn.Org
			dc["network"] = bgp.Prefix
		}
		resp["datacenter"] = dc
	}
	if isVPN {
		vo := map[string]any{}
		if vpn != nil {
			vo["ip"] = uintToIP(ip)
			vo["service"] = vpn.Service
			if vpn.URL != "" {
				vo["url"] = vpn.URL
			}
			if vpn.Type != "" {
				vo["type"] = vpn.Type
			}
			if vpn.LastSeen > 0 {
				vo["last_seen"] = vpn.LastSeen
				vo["last_seen_str"] = time.UnixMilli(vpn.LastSeen).UTC().Format("2006-01-02T15:04:05.000Z")
			}
			if vpn.Region != "" {
				vo["exit_node_region"] = vpn.Region
			}
			if vpn.Country != "" {
				vo["country_code"] = vpn.Country
			}
			if vpn.City != "" {
				vo["city_name"] = vpn.City
			}
			if vpn.Lat.Valid {
				vo["latitude"] = vpn.Lat.Float64
			}
			if vpn.Lon.Valid {
				vo["longitude"] = vpn.Lon.Float64
			}
			if vpn.Hostname != "" {
				vo["hostname"] = vpn.Hostname
			}
		} else {
			vo["is_vpn"] = true
			vo["service"] = ""
			vo["url"] = ""
			if anonKind != "" {
				vo["rule"] = anonRule
			}
		}
		resp["vpn"] = vo
	}

	// company
	companyVal := any(nil)
	buildCompany := func(r whoisRec) map[string]any {
		c := map[string]any{
			"name": r.Name, "abuser_score": fmt.Sprintf("%.4f (%s)", r.AbuserScore, labelScore(r.AbuserScore)),
			"domain": r.Domain, "type": r.Type,
			"network": uintToIP(r.Start) + " - " + uintToIP(r.End),
		}
		if r.Netname != "" {
			c["netname"] = r.Netname
		}
		return c
	}
	if allCompanies {
		recs := s.lookupAllWhois(ip)
		arr := make([]map[string]any, 0, len(recs))
		for _, r := range recs {
			arr = append(arr, buildCompany(r))
		}
		companyVal = arr
		resp["rir"] = nil
	} else if w != nil {
		companyVal = buildCompany(*w)
		if w.AbuseEmail != "" || w.AbuseName != "" {
			resp["abuse"] = map[string]any{"name": w.AbuseName, "address": w.AbuseAddr, "email": w.AbuseEmail, "phone": w.AbusePhone}
		}
	}
	resp["company"] = companyVal

	// asn
	if asn != nil {
		ao := map[string]any{
			"asn": asn.ASN, "abuser_score": fmt.Sprintf("%.4f (%s)", asn.AbuserScore, labelScore(asn.AbuserScore)),
			"descr": asn.Descr, "country": strings.ToLower(asn.Country), "active": asn.Active,
			"org": asn.Org, "domain": asn.Domain, "abuse": asn.Abuse, "type": asn.Type,
			"rir": asn.RIR,
		}
		if bgp != nil {
			ao["route"] = bgp.Prefix
		}
		if asn.Created != "" {
			ao["created"] = asn.Created
		}
		if asn.Updated != "" {
			ao["updated"] = asn.Updated
		}
		resp["asn"] = ao
	}
	resp["elapsed_ms"] = elapsed(start)
	return resp
}

func labelScore(score float64) string {
	pct := score * 100
	switch {
	case pct > 20:
		return "Very High"
	case pct >= 3:
		return "High"
	case pct >= 0.85:
		return "Elevated"
	case pct >= 0.05:
		return "Low"
	default:
		return "Very Low"
	}
}

func (s *server) lookupASNResponse(q string, start time.Time) (map[string]any, string, int) {
	asnStr := strings.ToUpper(strings.TrimSpace(q))
	asnStr = strings.TrimPrefix(asnStr, "AS")
	asnNum, err := strconv.ParseInt(asnStr, 10, 64)
	if err != nil {
		return errorJSON("Invalid IP Address or AS Number", "ERR_INVALID_IP_OR_ASN", 400, start), "", 400
	}
	a := s.lookupASN(asnNum)
	if a == nil {
		return map[string]any{"error": fmt.Sprintf("No data for ASN %d", asnNum)}, "", 200
	}
	out := map[string]any{
		"asn": a.ASN, "abuser_score": fmt.Sprintf("%.4f (%s)", a.AbuserScore, labelScore(a.AbuserScore)),
		"descr": a.Descr, "country": strings.ToLower(a.Country), "active": a.Active, "org": a.Org,
		"domain": a.Domain, "abuse": a.Abuse, "type": a.Type, "rir": a.RIR,
	}
	if a.Created != "" {
		out["created"] = a.Created
	}
	if a.Updated != "" {
		out["updated"] = a.Updated
	}
	var prefixes, prefixes6 []string
	rows, _ := s.db.Query("SELECT prefix FROM bgp_v4 WHERE asn=? ORDER BY start", asnNum)
	if rows != nil {
		for rows.Next() {
			var p string
			if rows.Scan(&p) == nil {
				prefixes = append(prefixes, p)
			}
		}
		rows.Close()
	}
	rows6, _ := s.db.Query("SELECT prefix FROM bgp_v6 WHERE asn=? ORDER BY start", asnNum)
	if rows6 != nil {
		for rows6.Next() {
			var p string
			if rows6.Scan(&p) == nil {
				prefixes6 = append(prefixes6, p)
			}
		}
		rows6.Close()
	}
	if prefixes == nil {
		prefixes = []string{}
	}
	if prefixes6 == nil {
		prefixes6 = []string{}
	}
	sort.Strings(prefixes)
	out["prefixes"] = prefixes
	out["prefixesIPv6"] = prefixes6
	out["elapsed_ms"] = elapsed(start)
	return out, "", 200
}

// ---------------------------------------------------------------------------
// HTTP handling, auth and quotas
// ---------------------------------------------------------------------------

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *server) checkKey(key string) (valid bool, limit int) {
	if key == "" {
		return false, 0
	}
	if s.keys[key] {
		return true, s.keyedLim
	}
	var disabled int
	var lim int
	if err := s.db.QueryRow("SELECT disabled, COALESCE(daily_limit,1000) FROM api_keys WHERE key=?", key).Scan(&disabled, &lim); err == nil {
		if disabled != 0 {
			return false, 0
		}
		return true, lim
	}
	return false, 0
}

func (s *server) consume(bucket string, limit int) (ok bool, remaining int, retryAfter int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	day := time.Now().UTC().Format("2006-01-02")
	u, exists := s.usage[bucket]
	if !exists || u.Day != day {
		u = &usageCounter{Day: day}
		s.usage[bucket] = u
	}
	if u.Count >= limit {
		now := time.Now().UTC()
		midnight := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC).Add(24 * time.Hour)
		return false, 0, int(time.Until(midnight).Seconds()) + 1
	}
	u.Count++
	return true, limit - u.Count, 0
}

func extractKey(r *http.Request, params map[string]string, bodyKey string) string {
	if auth := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	if k := r.Header.Get("X-API-Key"); k != "" {
		return k
	}
	if k := params["key"]; k != "" {
		return k
	}
	return bodyKey
}

func writeJSON(w http.ResponseWriter, v any, pretty bool) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if pretty {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(v)
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

func (s *server) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeJSON(w, map[string]any{"error": "Method not allowed", "error_code": "ERR_INVALID_HTTP_METHOD"}, false)
		return
	}
	start := time.Now()
	params := map[string]string{}
	for k, v := range r.URL.Query() {
		if len(v) > 0 {
			params[k] = v[0]
		}
	}
	format := firstOf(params, "format", "fmt", "output")
	pretty := params["pretty"] == "1" || strings.Contains(r.Header.Get("User-Agent"), "Mozilla")
	geolocMeta := params["geoloc_meta"] == "1" || params["geolocMeta"] == "1"
	allCompanies := params["all_companies"] == "1"

	// path based format: /json /csv /text /html /toon
	for _, f := range []string{"json", "csv", "text", "html", "toon"} {
		if strings.Trim(r.URL.Path, "/") == f {
			if format == "" {
				format = f
			}
		}
	}

	// POST body
	var body map[string]any
	if r.Method == http.MethodPost {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err := json.Unmarshal(raw, &body); err != nil {
			writeJSON(w, errorJSON("Invalid JSON body", "ERR_INVALID_JSON_BODY", 400, start), false)
			return
		}
		for _, k := range []string{"q", "query", "ip", "as", "asn", "key", "api_key", "apiKey", "format", "pretty", "geoloc_meta", "all_companies"} {
			if v, ok := body[k]; ok {
				if s, ok := v.(string); ok {
					params[k] = s
				} else if f, ok := v.(float64); ok {
					params[k] = strconv.FormatFloat(f, 'f', -1, 64)
				}
			}
		}
	}
	bodyKey := ""
	if body != nil {
		if k, ok := body["key"].(string); ok {
			bodyKey = k
		}
	}
	key := extractKey(r, params, bodyKey)
	keyed := false
	limit := s.keylessLim
	bucket := "ip:" + clientIP(r)
	if key != "" {
		valid, lim := s.checkKey(key)
		if !valid {
			writeJSON(w, errorJSON("The key is unknown or disabled", "ERR_FORBIDDEN_INVALID_API_KEY", 403, start), false)
			return
		}
		keyed = true
		limit = lim
		bucket = "key:" + key
	}

	// bulk lookup
	if body != nil && body["ips"] != nil {
		if !keyed {
			writeJSON(w, errorJSON("API key required for bulk lookups", "ERR_FORBIDDEN_API_KEY_REQUIRED", 403, start), false)
			return
		}
		arr, ok := body["ips"].([]any)
		if !ok {
			writeJSON(w, errorJSON("ips is not an array", "ERR_INVALID_BULK_INPUT_NOT_ARRAY", 400, start), false)
			return
		}
		seen := map[string]bool{}
		var entries []string
		for _, v := range arr {
			if s, ok := v.(string); ok && s != "" && !seen[s] {
				seen[s] = true
				entries = append(entries, s)
			}
		}
		if len(entries) == 0 {
			writeJSON(w, errorJSON("ips holds no valid entry", "ERR_INVALID_BULK_INPUT_EMPTY", 400, start), false)
			return
		}
		if len(entries) > 1000 {
			writeJSON(w, errorJSON("More than 1,000 unique entries in ips", "ERR_BULK_LIMIT_EXCEEDED", 400, start), false)
			return
		}
		out := map[string]any{}
		for _, e := range entries {
			if ok, _, _ := s.consume(bucket, limit); !ok {
				writeJSON(w, errorJSON("Quota exceeded", "ERR_QUOTA_EXCEEDED", 429, start), false)
				return
			}
			resp, _, _ := s.lookup(e, true, false, false, false)
			out[e] = resp
		}
		out["total_elapsed_ms"] = elapsed(start)
		writeJSON(w, out, pretty)
		return
	}

	// whois raw endpoint
	if wq := params["whois"]; wq != "" {
		ip := net.ParseIP(wq)
		if ip == nil || ip.To4() == nil {
			writeJSON(w, errorJSON("Invalid IP Address", "ERR_INVALID_IP_OR_ASN", 400, start), false)
			return
		}
		rec := s.lookupWhois(ipv4ToUint(ip.To4()))
		if rec == nil {
			writeJSON(w, map[string]any{"error": "No WHOIS record"}, false)
			return
		}
		writeJSON(w, map[string]any{"start": uintToIP(rec.Start), "end": uintToIP(rec.End), "rir": rec.RIR,
			"network": uintToIP(rec.Start) + " - " + uintToIP(rec.End), "raw": rec.Raw, "record": rec}, pretty)
		return
	}

	q := firstOf(params, "q", "query", "ip", "as", "asn")
	if q == "" {
		q = clientIP(r)
	}
	if !keyed {
		if ok, _, retry := s.consume(bucket, limit); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			writeJSON(w, errorJSON("Free tier exhausted", "ERR_FREE_TIER_EXHAUSTED", 429, start), false)
			return
		}
	} else {
		if ok, _, retry := s.consume(bucket, limit); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			writeJSON(w, errorJSON("Quota exceeded", "ERR_QUOTA_EXCEEDED", 429, start), false)
			return
		}
	}

	resp, _, status := s.lookup(q, keyed, pretty, geolocMeta, allCompanies)
	if format == "" || format == "json" {
		writeJSON(w, resp, pretty)
		return
	}
	if status != 200 {
		writeJSON(w, resp, false)
		return
	}
	switch format {
	case "text":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		for _, k := range []string{"ip", "rir", "hostname", "is_datacenter", "is_vpn", "is_tor", "is_proxy", "is_abuser", "elapsed_ms"} {
			fmt.Fprintf(w, "%s: %v\n", k, resp[k])
		}
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"ip", "rir", "hostname", "is_datacenter", "is_vpn", "is_tor", "is_proxy", "is_abuser"})
		_ = cw.Write([]string{fmt.Sprint(resp["ip"]), fmt.Sprint(resp["rir"]), fmt.Sprint(resp["hostname"]),
			fmt.Sprint(resp["is_datacenter"]), fmt.Sprint(resp["is_vpn"]), fmt.Sprint(resp["is_tor"]),
			fmt.Sprint(resp["is_proxy"]), fmt.Sprint(resp["is_abuser"])})
		cw.Flush()
	case "html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<!doctype html><meta charset=utf-8><title>ipapi-clone</title><pre>%s</pre>",
			strings.ReplaceAll(fmt.Sprintf("%v", resp), "<", "&lt;"))
	case "toon":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		b, _ := json.Marshal(resp)
		fmt.Fprintf(w, "ip:%v\n", resp["ip"])
		_ = b
	default:
		writeJSON(w, resp, pretty)
	}
}

func firstOf(m map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := m[k]; v != "" {
			return v
		}
	}
	return ""
}
