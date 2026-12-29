// Package waf mengimplementasikan engine Web Application Firewall:
// pencocokan aturan berbasis regex, rate limiting, IP block/allow list,
// dan pencatatan request.
package waf

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"mirwaf/internal/model"
	"mirwaf/internal/store"
)

// Match adalah hasil evaluasi satu request.
type Match struct {
	Blocked    bool
	Action     string // allow|block|challenge|log
	RuleID     string
	RuleName   string
	Severity   string
	RuleTarget string
	Reason     string
}

// Engine adalah WAF runtime yang memuat aturan terkompilasi + state rate limit.
type Engine struct {
	store *store.Store

	mu    sync.RWMutex
	rules []compiledRule
	// siteDisabled: site_id -> rule_id yang dimatikan khusus situs tersebut.
	siteDisabled map[int64]map[string]bool
	ipList       struct {
		block map[string]time.Time // ip -> expires (zero = permanent)
		allow map[string]bool
		// CIDR yang diblokir atau diizinkan (prefix -> expires/allow).
		blockNets []cidrEntry
		allowNets []cidrEntry
	}

	// rate limiting sliding window: key = ip -> timestamps
	rlMu     sync.Mutex
	rlHits   map[string][]time.Time
	rlLimit  int
	rlWindow time.Duration

	defaultMode string
}

// cidrEntry menyimpan satu prefiks CIDR beserta masa berlakunya.
type cidrEntry struct {
	net *net.IPNet
	exp time.Time
}

type compiledRule struct {
	rule model.WAFRule
	re   *regexp.Regexp
}

// NewEngine membuat engine baru dengan aturan & IP list dari store.
func NewEngine(s *store.Store, defaultMode string) (*Engine, error) {
	e := &Engine{
		store:       s,
		rlHits:      map[string][]time.Time{},
		rlLimit:     120, // default per window
		rlWindow:    time.Minute,
		defaultMode: defaultMode,
	}
	e.ipList.block = map[string]time.Time{}
	e.ipList.allow = map[string]bool{}
	e.siteDisabled = map[int64]map[string]bool{}
	if err := e.ReloadRules(); err != nil {
		return nil, err
	}
	if err := e.ReloadIPRules(); err != nil {
		return nil, err
	}
	if err := e.ReloadSiteRuleOverrides(); err != nil {
		return nil, err
	}
	return e, nil
}

// ReloadRules memuat ulang aturan dari database.
func (e *Engine) ReloadRules() error {
	rules, err := e.store.ListEnabledRules()
	if err != nil {
		return err
	}
	compiled := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			continue // lewati pola tidak valid
		}
		compiled = append(compiled, compiledRule{rule: r, re: re})
	}
	e.mu.Lock()
	e.rules = compiled
	e.mu.Unlock()
	return nil
}

// ReloadIPRules memuat ulang block/allow list.
func (e *Engine) ReloadIPRules() error {
	list, err := e.store.ListIPRules()
	if err != nil {
		return err
	}
	block := map[string]time.Time{}
	allow := map[string]bool{}
	var blockNets, allowNets []cidrEntry
	now := time.Now()
	for _, r := range list {
		if r.ExpiresAt != nil && r.ExpiresAt.Before(now) {
			continue
		}
		// Entri berbentuk CIDR (mis. 203.0.113.0/24) dipisahkan.
		if _, ipnet, cerr := net.ParseCIDR(strings.TrimSpace(r.IP)); cerr == nil {
			exp := time.Time{}
			if r.ExpiresAt != nil {
				exp = *r.ExpiresAt
			}
			if r.ListType == "allow" {
				allowNets = append(allowNets, cidrEntry{net: ipnet, exp: exp})
			} else {
				blockNets = append(blockNets, cidrEntry{net: ipnet, exp: exp})
			}
			continue
		}
		if r.ListType == "allow" {
			allow[r.IP] = true
		} else {
			var exp time.Time
			if r.ExpiresAt != nil {
				exp = *r.ExpiresAt
			}
			block[r.IP] = exp
		}
	}
	e.mu.Lock()
	e.ipList.block = block
	e.ipList.allow = allow
	e.ipList.blockNets = blockNets
	e.ipList.allowNets = allowNets
	e.mu.Unlock()
	return nil
}

// SetRateLimit mengatur tingkat rate limit.
func (e *Engine) SetRateLimit(limit int, window time.Duration) {
	if limit <= 0 {
		limit = 120
	}
	e.rlMu.Lock()
	e.rlLimit = limit
	e.rlWindow = window
	e.rlMu.Unlock()
}

// ipStatus memeriksa apakah IP diblokir atau di-allow.
func (e *Engine) ipStatus(ip string) (blocked bool, allowed bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	parsed := net.ParseIP(ip)
	// Allow list dievaluasi lebih dulu (termasuk CIDR allow).
	if e.ipList.allow[ip] {
		return false, true
	}
	if parsed != nil {
		for _, c := range e.ipList.allowNets {
			if c.net.Contains(parsed) && (c.exp.IsZero() || time.Now().Before(c.exp)) {
				return false, true
			}
		}
	}
	if exp, ok := e.ipList.block[ip]; ok {
		if exp.IsZero() || time.Now().Before(exp) {
			return true, false
		}
	}
	if parsed != nil {
		for _, c := range e.ipList.blockNets {
			if c.net.Contains(parsed) && (c.exp.IsZero() || time.Now().Before(c.exp)) {
				return true, false
			}
		}
	}
	return false, false
}

// CheckRateLimit mengembalikan true jika request melebihi ambang.
func (e *Engine) CheckRateLimit(ip string) bool {
	return e.checkRateLimitKey(ip, e.rlLimit)
}

// CheckSiteRateLimit menerapkan ambang rate limit khusus situs untuk IP
// tertentu. limit <= 0 berarti memakai ambang global.
func (e *Engine) CheckSiteRateLimit(siteID int64, ip string, limit int) bool {
	if limit <= 0 {
		return false
	}
	return e.checkRateLimitKey("site:"+itoa64(siteID)+":"+ip, limit)
}

func (e *Engine) checkRateLimitKey(key string, limit int) bool {
	e.rlMu.Lock()
	defer e.rlMu.Unlock()
	now := time.Now()
	window := e.rlWindow
	cutoff := now.Add(-window)
	hits := e.rlHits[key]
	kept := hits[:0]
	for _, t := range hits {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	e.rlHits[key] = kept
	if len(e.rlHits) > 50000 {
		e.cleanupRL(now)
	}
	if limit <= 0 {
		limit = e.rlLimit
	}
	return len(kept) > limit
}

func itoa64(v int64) string {
	return strconv.FormatInt(v, 10)
}

func (e *Engine) cleanupRL(now time.Time) {
	cutoff := now.Add(-e.rlWindow)
	for ip, hits := range e.rlHits {
		if len(hits) == 0 || hits[len(hits)-1].Before(cutoff) {
			delete(e.rlHits, ip)
		}
	}
}

// ReloadSiteRuleOverrides memuat ulang override aturan per situs dari database.
func (e *Engine) ReloadSiteRuleOverrides() error {
	overrides, err := e.store.ListAllSiteDisabledRules()
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.siteDisabled = overrides
	e.mu.Unlock()
	return nil
}

// Inspect mengevaluasi request terhadap aturan WAF tanpa override per situs.
// siteMode adalah mode efektif situs (block/monitor), kosong memakai default.
func (e *Engine) Inspect(r *http.Request, siteMode string) Match {
	return e.inspect(r, 0, siteMode)
}

// InspectForSite mengevaluasi request dengan mempertimbangkan aturan yang
// dimatikan khusus untuk situs (override di menu Config situs).
func (e *Engine) InspectForSite(r *http.Request, siteID int64, siteMode string) Match {
	return e.inspect(r, siteID, siteMode)
}

func (e *Engine) inspect(r *http.Request, siteID int64, siteMode string) Match {
	ip := ClientIP(r)
	if blocked, _ := e.ipStatus(ip); blocked {
		return Match{Blocked: true, Action: "block", RuleID: "WAF-IP-BLOCK", RuleName: "IP Blocklist", Severity: "high", Reason: "IP ada dalam daftar blokir"}
	}
	if _, allowed := e.ipStatus(ip); allowed {
		return Match{Action: "allow"}
	}
	if e.CheckRateLimit(ip) {
		return Match{Blocked: true, Action: "block", RuleID: "WAF-RATE-LIMIT", RuleName: "Rate Limit", Severity: "medium", Reason: "Terlalu banyak request"}
	}

	body := ""
	if r.Body != nil && (r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodPatch) {
		// Baca terbatas untuk inspeksi (tidak menghabiskan body streaming).
		body = peekBody(r, 64*1024)
	}
	targets := buildTargets(r, body)

	e.mu.RLock()
	rules := e.rules
	var disabled map[string]bool
	if siteID > 0 {
		disabled = e.siteDisabled[siteID]
	}
	e.mu.RUnlock()

	var best Match
	severityRank := map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}
	bestRank := 0
	for _, cr := range rules {
		rune := cr.rule
		if disabled[rune.RuleID] {
			continue
		}
		if rune.Method != "" && !strings.EqualFold(rune.Method, r.Method) {
			continue
		}
		val := targets[rune.Target]
		if rune.Target == "all" {
			val = targets["all"]
		}
		if val == "" || !cr.re.MatchString(val) {
			continue
		}
		rank := severityRank[rune.Severity]
		if rank > bestRank {
			bestRank = rank
			best = Match{
				Action:     rune.Action,
				RuleID:     rune.RuleID,
				RuleName:   rune.Name,
				Severity:   rune.Severity,
				RuleTarget: rune.Target,
				Reason:     "Cocok dengan aturan " + rune.RuleID,
			}
		}
	}
	if best.Action == "" {
		return Match{Action: "allow"}
	}
	// Mode monitor: jangan blokir, hanya catat.
	mode := siteMode
	if mode == "" {
		mode = e.defaultMode
	}
	if mode == "monitor" && best.Action == "block" {
		best.Action = "log"
		best.Blocked = false
		return best
	}
	if best.Action == "block" || best.Action == "challenge" {
		best.Blocked = true
	}
	return best
}

// buildTargets menyiapkan string-target untuk dicocokkan regex aturan.
func buildTargets(r *http.Request, body string) map[string]string {
	t := map[string]string{}
	q := r.URL.RawQuery
	path := r.URL.Path
	if r.URL.RawPath != "" {
		path = r.URL.RawPath
	}
	ua := r.UserAgent()
	headers := ""
	for k, v := range r.Header {
		headers += k + ": " + strings.Join(v, ", ") + "\n"
	}
	// Decode URL-encoding agar payload seperti %55NION%20SELECT tetap terdeteksi.
	decQ, _ := url.QueryUnescape(q)
	decPath, _ := url.PathUnescape(path)
	decBody, _ := url.QueryUnescape(body)
	// Multipart/form-data: ekstrak nilai field dan nama file agar payload
	// tidak lolos karena terbungkus boundary.
	decBody += " " + extractMultipartPayload(body)
	// JSON nested: ratakan nilai string/objek bersarang menjadi payload datar.
	decBody += " " + flattenJSONPayload(body)
	// Normalisasi tambahan: hapus komentar SQL dan spasi ganda.
	normQ := normalizePayload(decQ)
	normBody := normalizePayload(decBody)

	t["path"] = path + "?" + q + " " + decPath + "?" + decQ
	t["query"] = q + " " + decQ + " " + normQ
	t["body"] = body + " " + decBody + " " + normBody
	t["header"] = headers
	t["user-agent"] = ua
	// all: gabungan path+query+body+headers+ua (mentah + ter-decode)
	t["all"] = path + "?" + q + " " + decPath + "?" + decQ + " " + body + " " + decBody + " " +
		normQ + " " + normBody + " " + headers + " " + ua
	return t
}

// normalizePayload menyederhanakan payload untuk deteksi: spasi beruntun
// dirapikan dan komentar SQL (`/**/`) diganti spasi.
func normalizePayload(s string) string {
	if s == "" {
		return s
	}
	s = sqlCommentRE.ReplaceAllString(s, " ")
	s = multiSpaceRE.ReplaceAllString(s, " ")
	return s
}

var (
	sqlCommentRE = regexp.MustCompile(`/\*.*?\*/`)
	multiSpaceRE = regexp.MustCompile(`\s+`)
)

// peekBody membaca body (maks n byte) lalu mengembalikan isi dan restore body agar
// handler upstream tetap menerima body lengkap.
func peekBody(r *http.Request, n int64) string {
	if r.Body == nil {
		return ""
	}
	limited := io.LimitReader(r.Body, n)
	data, _ := io.ReadAll(limited)
	r.Body = &restoredBody{Reader: io.MultiReader(bytes.NewReader(data), r.Body), CloseFunc: r.Body.Close}
	return string(data)
}

// restoredBody menjaga body request tetap bisa dibaca penuh oleh upstream.
type restoredBody struct {
	io.Reader
	CloseFunc func() error
}

func (b *restoredBody) Close() error {
	if b.CloseFunc != nil {
		return b.CloseFunc()
	}
	return nil
}

// ClientIP mengambil IP klien dari CF-Connecting-IP / X-Forwarded-For /
// X-Real-IP / RemoteAddr.
func ClientIP(r *http.Request) string {
	if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
		if parsed := net.ParseIP(cf); parsed != nil {
			return cf
		}
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		ip := strings.TrimSpace(parts[0])
		if parsed := net.ParseIP(ip); parsed != nil {
			return ip
		}
	}
	if xr := r.Header.Get("X-Real-IP"); xr != "" {
		if parsed := net.ParseIP(strings.TrimSpace(xr)); parsed != nil {
			return strings.TrimSpace(xr)
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}
