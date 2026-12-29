// Package proxy mengimplementasikan reverse proxy multi-backend dengan
// terminasi TLS opsional, load balancing round-robin + health check,
// serta middleware WAF (logging, block, challenge).
package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"mirwaf/internal/model"
	"mirwaf/internal/store"
	"mirwaf/internal/waf"
)

// siteRouter memegang proxy per domain/site beserta backend round-robin.
type siteRouter struct {
	site     model.Site
	security model.SiteSecurity
	backends []*backend
	rr       uint64
}

type backend struct {
	url     string
	target  *url.URL
	proxy   *httputil.ReverseProxy
	weight  int
	healthy atomic.Bool
	// active adalah jumlah request sedang diproses (untuk least-connections).
	active atomic.Int64
}

// Manager mengelola semua site proxy dan listener HTTP/HTTPS.
type Manager struct {
	store         *store.Store
	engine        *waf.Engine
	metrics       *aiMetrics
	mu            sync.RWMutex
	routes        map[string]*siteRouter // host (lowercase, tanpa port) -> router
	defaultRoute  *siteRouter
	tlsConfig     *tls.Config
	certManager   CertProvider
	blockRedirect bool
	logf          func(string, ...interface{})
	challengeKey  []byte
}

// aiMetrics adalah antarmuka sempit untuk mengirim sample ke agen AI tanpa
// membuat paket proxy bergantung pada implementasi collector.
type aiMetrics struct {
	Record func(sample MetricSample)
	Health func(samples []MetricBackendHealth)
}

// MetricBackendHealth adalah status health satu backend untuk agen AI.
type MetricBackendHealth struct {
	SiteID  int64
	Domain  string
	URL     string
	Healthy bool
}

// MetricSample adalah sample yang dikirim proxy per request.
type MetricSample struct {
	SiteID     int64
	Domain     string
	IP         string
	Status     int
	Action     string
	RuleID     string
	RuleName   string
	LatencyMS  int
	BackendErr bool
}

// CertProvider menyediakan sertifikat TLS terkelola (dari menu SSL).
type CertProvider interface {
	// GetCertificate mengembalikan sertifikat untuk SNI hostname (bila ada).
	GetCertificate(host string) (*tls.Certificate, error)
}

// NewManager membuat Manager proxy dan memuat site dari store.
func NewManager(st *store.Store, engine *waf.Engine) (*Manager, error) {
	m := &Manager{
		store:  st,
		engine: engine,
		routes: map[string]*siteRouter{},
		logf:   log.Printf,
	}
	if err := m.Reload(); err != nil {
		return nil, err
	}
	return m, nil
}

// SetCertProvider memasang provider sertifikat TLS (biasanya dari paket ssl).
func (m *Manager) SetCertProvider(p CertProvider) { m.certManager = p }

// SetMetrics memasang hook metrik opsional untuk agen AI. Sample dikirim
// setelah setiap request diproses, tanpa mengubah perilaku proxy.
func (m *Manager) SetMetrics(record func(sample MetricSample)) {
	m.SetMetricsWithHealth(record, nil)
}

// SetMetricsWithHealth memasang hook metrik request sekaligus status health
// backend untuk agen AI.
func (m *Manager) SetMetricsWithHealth(record func(sample MetricSample), health func(samples []MetricBackendHealth)) {
	if record == nil && health == nil {
		m.mu.Lock()
		m.metrics = nil
		m.mu.Unlock()
		return
	}
	m.mu.Lock()
	m.metrics = &aiMetrics{Record: record, Health: health}
	m.mu.Unlock()
}

// MetricSink mengembalikan hook metrik saat ini (nil bila tidak dipasang).
func (m *Manager) MetricSink() func(sample MetricSample) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.metrics == nil {
		return nil
	}
	return m.metrics.Record
}

// Reload memuat ulang seluruh site dari database.
func (m *Manager) Reload() error {
	sites, err := m.store.ListSites()
	if err != nil {
		return err
	}
	routes := map[string]*siteRouter{}
	security, err := m.store.ListSiteSecurity()
	if err != nil {
		return err
	}
	for _, s := range sites {
		r := m.buildRouter(s, security[s.ID])
		host := normalizeHost(s.Domain)
		routes[host] = r
		// dukung www. otomatis bila domain apex.
		if !strings.HasPrefix(host, "www.") {
			routes["www."+host] = r
		}
	}
	m.mu.Lock()
	m.routes = routes
	m.mu.Unlock()
	return nil
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	return h
}

func (m *Manager) buildRouter(s model.Site, sec model.SiteSecurity) *siteRouter {
	r := &siteRouter{site: s, security: sec}
	for _, up := range s.Upstreams {
		raw := strings.TrimSpace(up.URL)
		if raw == "" {
			continue
		}
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue
		}
		b := &backend{url: raw, target: u, weight: up.Weight}
		if b.weight <= 0 {
			b.weight = 1
		}
		b.healthy.Store(true)
		timeout := time.Duration(sec.UpstreamTimeoutSeconds) * time.Second
		b.proxy = newReverseProxyWithTimeout(u, timeout)
		r.backends = append(r.backends, b)
	}
	return r
}

// ServeHTTP menangani request yang masuk: memilih site berdasarkan Host,
// menjalankan WAF, lalu meneruskan ke backend.
func (m *Manager) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host := normalizeHost(r.Host)
	m.mu.RLock()
	router, ok := m.routes[host]
	// fallback pencocokan wildcard/subdomain? pakai domain exact dulu.
	m.mu.RUnlock()
	if !ok || router == nil {
		// Bila hanya ada satu site dan request berasal dari domain tak terdaftar,
		// catat dan tolak soft dengan 421.
		http.Error(w, "421 Misdirected Request: domain tidak terdaftar", http.StatusMisdirectedRequest)
		return
	}

	start := time.Now()
	ip := waf.ClientIP(r)
	headers := securityHeaders(router.security)
	applyHeaderMap(w.Header(), headers)

	// Redirect HTTP->HTTPS jika force_https dan bukan TLS.
	if router.site.ForceHTTPS && r.TLS == nil {
		u := *r.URL
		u.Scheme = "https"
		u.Host = router.site.Domain
		http.Redirect(w, r, u.String(), http.StatusPermanentRedirect)
		return
	}

	// Maintenance mode: tolak semua trafik situs dengan 503.
	if router.security.MaintenanceMode {
		match := waf.Match{
			Blocked: true, Action: "block", RuleID: "SITE-MAINTENANCE",
			RuleName: "Maintenance Mode", Severity: "medium", Reason: "Situs dalam mode pemeliharaan",
		}
		status := http.StatusServiceUnavailable
		w.Header().Set("Retry-After", "3600")
		writeCustomError(w, router.security.ErrorPage503, status, `{"error":"Service temporarily unavailable (maintenance mode)"}`)
		m.recordRequest(router, r, ip, start, status, match)
		m.logf("[site] maintenance %s %s %s dari %s", r.Method, router.site.Domain, r.URL.Path, ip)
		return
	}

	// IP allow/deny khusus situs (di luar daftar IP global).
	if inIPList(ip, router.security.AllowedIPs) {
		// Diizinkan khusus situs: lewati pemeriksaan IP/WAF situs.
	} else if inIPList(ip, router.security.BlockedIPs) {
		match := waf.Match{
			Blocked: true, Action: "block", RuleID: "SITE-IP-BLOCK",
			RuleName: "Site IP Blocklist", Severity: "high", Reason: "IP diblokir khusus untuk situs ini",
		}
		status := http.StatusForbidden
		w.Header().Set("X-WAF-Blocked", "1")
		writeCustomError(w, router.security.ErrorPage403, status, `{"error":"Request blocked by WAF","rule":"SITE-IP-BLOCK"}`)
		m.recordRequest(router, r, ip, start, status, match)
		return
	}

	// Batas method HTTP per situs (bila diatur).
	if allowed := router.security.AllowedMethods; strings.TrimSpace(allowed) != "" {
		if !methodAllowed(r.Method, allowed) {
			match := waf.Match{
				Blocked: true, Action: "block", RuleID: "SITE-METHOD",
				RuleName: "Method Not Allowed", Severity: "medium", Reason: "Method tidak diizinkan untuk situs ini",
			}
			status := http.StatusMethodNotAllowed
			w.Header().Set("Allow", strings.TrimSpace(allowed))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"Method not allowed"}`))
			m.recordRequest(router, r, ip, start, status, match)
			return
		}
	}

	// Batas ukuran body per situs (bila diatur). Content-Length diperiksa
	// lebih dulu; body yang melebihi batas ditolak 413.
	if maxBody := router.security.MaxBodyBytes; maxBody > 0 {
		if r.ContentLength > maxBody {
			match := waf.Match{
				Blocked: true, Action: "block", RuleID: "SITE-BODY-LIMIT",
				RuleName: "Payload Too Large", Severity: "medium", Reason: "Ukuran body melebihi batas situs",
			}
			status := http.StatusRequestEntityTooLarge
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":"Request body too large"}`))
			m.recordRequest(router, r, ip, start, status, match)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	}

	// Rate limit khusus situs (bila diatur).
	if router.security.RateLimitPerMinute > 0 && m.engine.CheckSiteRateLimit(router.site.ID, ip, router.security.RateLimitPerMinute) {
		match := waf.Match{
			Blocked: true, Action: "block", RuleID: "SITE-RATE-LIMIT",
			RuleName: "Site Rate Limit", Severity: "medium", Reason: "Terlalu banyak request untuk situs ini",
		}
		status := http.StatusTooManyRequests
		w.Header().Set("X-WAF-Blocked", "1")
		writeCustomError(w, router.security.ErrorPage429, status, `{"error":"Too many requests"}`)
		m.recordRequest(router, r, ip, start, status, match)
		return
	}

	// Bila sebelumnya sudah lolos challenge (cookie valid), lewati blokir
	// aksi challenge untuk IP ini.
	challengePassed := m.verifyChallenge(r, ip)

	match := m.engine.InspectForSite(r, router.site.ID, router.site.WAFMode)
	if challengePassed && match.Action == "challenge" {
		match = waf.Match{Action: "allow", Blocked: false}
	}

	status := 0
	if match.Blocked {
		status = http.StatusForbidden
		if match.Action == "challenge" {
			status = http.StatusTooManyRequests
		}
		if match.Action == "challenge" {
			m.serveChallenge(w, r, match, router.security)
		} else {
			m.writeBlockWithPage(w, r, match, router.security)
		}
	} else {
		backend, stickyName := router.pickBackendFor(r)
		if backend == nil {
			status = http.StatusBadGateway
			http.Error(w, "502 Bad Gateway: tidak ada backend tersedia", http.StatusBadGateway)
		} else {
			if stickyName != "" {
				http.SetCookie(w, &http.Cookie{
					Name: stickyName, Value: backend.url, Path: "/",
					HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 3600,
				})
			}
			backend.active.Add(1)
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK, headers: headers}
			backend.proxy.ServeHTTP(rec, r)
			backend.active.Add(-1)
			status = rec.status
		}
	}

	// Log request.
	m.recordRequest(router, r, ip, start, status, match)

	if match.Blocked {
		m.logf("[WAF] BLOCK %s %s %s dari %s (rule %s)", r.Method, router.site.Domain, r.URL.Path, ip, match.RuleID)
	}
}

// recordRequest menyimpan satu baris log trafik untuk situs.
func (m *Manager) recordRequest(router *siteRouter, r *http.Request, ip string, start time.Time, status int, match waf.Match) {
	entry := &model.RequestLog{
		SiteID:    router.site.ID,
		Domain:    router.site.Domain,
		IP:        ip,
		Method:    r.Method,
		Path:      r.URL.Path,
		Status:    status,
		Action:    actionName(match),
		RuleID:    match.RuleID,
		RuleName:  match.RuleName,
		Severity:  match.Severity,
		UserAgent: r.UserAgent(),
		LatencyMS: int(time.Since(start).Milliseconds()),
	}
	_ = m.store.InsertRequestLog(entry)
	if m.metrics != nil && m.metrics.Record != nil {
		backendErr := status >= 500 && !match.Blocked
		m.metrics.Record(MetricSample{
			SiteID:     router.site.ID,
			Domain:     router.site.Domain,
			IP:         ip,
			Status:     status,
			Action:     entry.Action,
			RuleID:     match.RuleID,
			RuleName:   match.RuleName,
			LatencyMS:  entry.LatencyMS,
			BackendErr: backendErr,
		})
	}
}

// statusRecorder menangkap status code respons untuk logging.
type statusRecorder struct {
	http.ResponseWriter
	status  int
	wrote   bool
	headers map[string]string
}

func (s *statusRecorder) applyHeaders() {
	for k, v := range s.headers {
		s.ResponseWriter.Header().Set(k, v)
	}
}

func (s *statusRecorder) WriteHeader(code int) {
	s.applyHeaders()
	if !s.wrote {
		s.status = code
		s.wrote = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(p []byte) (int, error) {
	s.applyHeaders()
	if !s.wrote {
		s.wrote = true
	}
	return s.ResponseWriter.Write(p)
}

// Hijack memungkinkan protokol upgrade (websocket) bila dibutuhkan.
func (s *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := s.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijack tidak didukung")
	}
	return h.Hijack()
}

// Flush meneruskan flush agar streaming (SSE/WebSocket) bekerja.
func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func actionName(m waf.Match) string {
	if m.Action == "" {
		return "allow"
	}
	return m.Action
}

func (m *Manager) writeBlock(w http.ResponseWriter, r *http.Request, match waf.Match) {
	m.writeBlockWithPage(w, r, match, model.SiteSecurity{})
}

// writeBlockWithPage menulis respons blokir dengan halaman error kustom situs
// bila tersedia.
func (m *Manager) writeBlockWithPage(w http.ResponseWriter, r *http.Request, match waf.Match, sec model.SiteSecurity) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-WAF-Blocked", "1")
	code := http.StatusForbidden
	if match.Action == "challenge" {
		code = http.StatusTooManyRequests
	}
	page := sec.ErrorPage403
	if code == http.StatusTooManyRequests {
		page = sec.ErrorPage429
	}
	if strings.TrimSpace(page) != "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(code)
		_, _ = w.Write([]byte(page))
		return
	}
	w.WriteHeader(code)
	// body minimal, tidak membocorkan detail internal.
	_, _ = w.Write([]byte(`{"error":"Request blocked by WAF","rule":"` + match.RuleID + `"}`))
}

// writeCustomError menulis halaman error kustom (bila diisi) atau body JSON
// bawaan untuk status tertentu.
func writeCustomError(w http.ResponseWriter, page string, status int, fallback string) {
	if strings.TrimSpace(page) != "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(page))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(fallback))
}

// inIPList memeriksa apakah IP cocok dengan daftar IP/CIDR yang dipisah koma
// atau baris baru.
func inIPList(ip, list string) bool {
	if strings.TrimSpace(list) == "" {
		return false
	}
	parsed := net.ParseIP(strings.TrimSpace(ip))
	for _, entry := range strings.FieldsFunc(list, func(r rune) bool {
		return r == ',' || r == '\n' || r == ' ' || r == ';'
	}) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if entry == ip {
			return true
		}
		if _, ipnet, err := net.ParseCIDR(entry); err == nil && parsed != nil && ipnet.Contains(parsed) {
			return true
		}
	}
	return false
}

// securityHeaders menyusun header keamanan sesuai pengaturan situs.
func securityHeaders(sec model.SiteSecurity) map[string]string {
	headers := map[string]string{}
	if sec.SecurityHeaders {
		headers["X-Content-Type-Options"] = "nosniff"
		headers["X-Frame-Options"] = "DENY"
		headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
		headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
		headers["X-Permitted-Cross-Domain-Policies"] = "none"
	}
	if sec.HSTS {
		headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
	}
	if csp := strings.TrimSpace(sec.CSP); csp != "" {
		headers["Content-Security-Policy"] = csp
	}
	return headers
}

func applyHeaderMap(dst http.Header, headers map[string]string) {
	for k, v := range headers {
		dst.Set(k, v)
	}
}

// pickBackend memilih backend secara weighted round robin di antara yang healthy.
func (r *siteRouter) pickBackend() *backend {
	b, _ := r.pickBackendFor(nil)
	return b
}

// pickBackendFor memilih backend sehat sesuai mode LB situs. Mengembalikan
// nama cookie sticky (bila mode sticky dan request tidak membawa cookie yang
// cocok) agar pemanggil dapat menyetelnya.
func (r *siteRouter) pickBackendFor(req *http.Request) (*backend, string) {
	mode := strings.ToLower(strings.TrimSpace(r.security.UpstreamLBMode))
	var healthy []*backend
	for _, b := range r.backends {
		if b.healthy.Load() {
			healthy = append(healthy, b)
		}
	}
	if len(healthy) == 0 {
		return nil, ""
	}
	switch mode {
	case "least_conn":
		best := healthy[0]
		bestLoad := float64(best.active.Load()) / float64(maxInt(best.weight, 1))
		for _, b := range healthy[1:] {
			load := float64(b.active.Load()) / float64(maxInt(b.weight, 1))
			if load < bestLoad {
				best, bestLoad = b, load
			}
		}
		return best, ""
	case "sticky":
		cookieName := strings.TrimSpace(r.security.StickyCookieName)
		if cookieName == "" {
			cookieName = "waf_backend"
		}
		if req != nil {
			if c, err := req.Cookie(cookieName); err == nil {
				for _, b := range healthy {
					if c.Value == b.url {
						return b, ""
					}
				}
			}
		}
		// Belum ada cookie: pilih round robin lalu set cookie.
		return r.weightedRR(healthy), cookieName
	}
	return r.weightedRR(healthy), ""
}

func (r *siteRouter) weightedRR(healthy []*backend) *backend {
	total := 0
	for _, b := range healthy {
		total += b.weight
	}
	n := int(atomic.AddUint64(&r.rr, 1)-1) % total
	acc := 0
	for _, b := range healthy {
		acc += b.weight
		if n < acc {
			return b
		}
	}
	return healthy[0]
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func newReverseProxy(target *url.URL) *httputil.ReverseProxy {
	return newReverseProxyWithTimeout(target, 0)
}

// newReverseProxyWithTimeout membuat reverse proxy dengan batas waktu respons
// header (0 = default 30 detik).
func newReverseProxyWithTimeout(target *url.URL, timeout time.Duration) *httputil.ReverseProxy {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	p := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.SetXForwarded()
			pr.Out.Host = target.Host
		},
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			ResponseHeaderTimeout: timeout,
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("[proxy] error upstream %s: %v", target, err)
			http.Error(w, "502 Bad Gateway", http.StatusBadGateway)
		},
	}
	return p
}

// StartHealthCheck menjalankan TCP probe berkala ke seluruh backend.
// Backend yang gagal tersambung ditandai unhealthy dan dilewati oleh
// load balancer sampai kembali sehat.
func (m *Manager) StartHealthCheck(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.healthCheck()
			}
		}
	}()
}

func (m *Manager) healthCheck() {
	m.mu.RLock()
	routers := make([]*siteRouter, 0, len(m.routes))
	seen := map[*siteRouter]bool{}
	for _, r := range m.routes {
		if !seen[r] {
			seen[r] = true
			routers = append(routers, r)
		}
	}
	m.mu.RUnlock()

	type healthSample struct {
		SiteID  int64
		Domain  string
		URL     string
		Healthy bool
	}
	var samples []healthSample
	for _, r := range routers {
		for _, b := range r.backends {
			addr := b.target.Host
			if _, _, err := net.SplitHostPort(addr); err != nil {
				if b.target.Scheme == "https" {
					addr = net.JoinHostPort(addr, "443")
				} else {
					addr = net.JoinHostPort(addr, "80")
				}
			}
			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err != nil {
				if b.healthy.Swap(false) {
					m.logf("[health] backend %s tidak sehat: %v", b.url, err)
				}
				samples = append(samples, healthSample{SiteID: r.site.ID, Domain: r.site.Domain, URL: b.url, Healthy: false})
				continue
			}
			_ = conn.Close()
			if !b.healthy.Swap(true) {
				m.logf("[health] backend %s kembali sehat", b.url)
			}
			samples = append(samples, healthSample{SiteID: r.site.ID, Domain: r.site.Domain, URL: b.url, Healthy: true})
		}
	}
	if m.metrics != nil && m.metrics.Health != nil && len(samples) > 0 {
		out := make([]MetricBackendHealth, 0, len(samples))
		for _, s := range samples {
			out = append(out, MetricBackendHealth{
				SiteID: s.SiteID, Domain: s.Domain, URL: s.URL, Healthy: s.Healthy,
			})
		}
		m.metrics.Health(out)
	}
}

// Listener memperbaiki alamat untuk ListenAndServe.
func (m *Manager) StartHTTP(addr string) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           m,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	return srv.ListenAndServe()
}

// StartHTTPS menjalankan listener TLS dengan GetCertificate dinamis.
func (m *Manager) StartHTTPS(addr string) error {
	if m.certManager == nil {
		return errors.New("cert provider belum diset")
	}
	m.tlsConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert, err := m.certManager.GetCertificate(hello.ServerName)
			if err != nil || cert == nil {
				return nil, errors.New("sertifikat tidak ditemukan untuk " + hello.ServerName)
			}
			return cert, nil
		},
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           m,
		TLSConfig:         m.tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	return srv.ListenAndServeTLS("", "")
}

// methodAllowed memeriksa apakah method termasuk dalam daftar yang diizinkan
// (dipisah koma, case-insensitive).
func methodAllowed(method, allowed string) bool {
	for _, m := range strings.Split(allowed, ",") {
		if strings.EqualFold(strings.TrimSpace(m), method) {
			return true
		}
	}
	return false
}
