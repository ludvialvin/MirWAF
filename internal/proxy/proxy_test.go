package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"mirwaf/internal/model"
	"mirwaf/internal/store"
	"mirwaf/internal/waf"
)

func setupProxy(t *testing.T, upstreams []model.Upstream) (*Manager, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if _, err := st.SeedDefaultRules(); err != nil {
		t.Fatal(err)
	}
	eng, err := waf.NewEngine(st, "block")
	if err != nil {
		t.Fatal(err)
	}
	site := &model.Site{Name: "Test", Domain: "demo.local", Upstreams: upstreams, WAFMode: "block"}
	if err := st.CreateSite(site); err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager(st, eng)
	if err != nil {
		t.Fatal(err)
	}
	return mgr, st
}

func TestMultiBackendRoundRobin(t *testing.T) {
	var hitsA, hitsB int
	beA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsA++
		fmt.Fprint(w, "A")
	}))
	defer beA.Close()
	beB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsB++
		fmt.Fprint(w, "B")
	}))
	defer beB.Close()

	mgr, _ := setupProxy(t, []model.Upstream{
		{URL: beA.URL, Weight: 1},
		{URL: beB.URL, Weight: 1},
	})

	for i := 0; i < 4; i++ {
		req := httptest.NewRequest("GET", "http://demo.local/hello", nil)
		req.Host = "demo.local"
		rec := httptest.NewRecorder()
		mgr.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d: status %d body=%s", i, rec.Code, rec.Body.String())
		}
	}
	if hitsA != 2 || hitsB != 2 {
		t.Fatalf("expected balanced 2/2, got A=%d B=%d", hitsA, hitsB)
	}
}

func TestProxyBlocksAttackAndLogs(t *testing.T) {
	var hits int
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		fmt.Fprint(w, "ok")
	}))
	defer be.Close()

	mgr, st := setupProxy(t, []model.Upstream{{URL: be.URL, Weight: 1}})

	// serangan SQLi ter-encode
	req := httptest.NewRequest("GET", "http://demo.local/search?q=1'%20UNION%20SELECT%20password%20FROM%20users--", nil)
	req.Host = "demo.local"
	rec := httptest.NewRecorder()
	mgr.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", rec.Code)
	}
	if hits != 0 {
		t.Fatalf("attack must not reach backend, hits=%d", hits)
	}
	if rec.Header().Get("X-WAF-Blocked") != "1" {
		t.Fatalf("missing X-WAF-Blocked header")
	}

	// request normal harus lewat
	ok := httptest.NewRequest("GET", "http://demo.local/hello", nil)
	ok.Host = "demo.local"
	rec2 := httptest.NewRecorder()
	mgr.ServeHTTP(rec2, ok)
	if rec2.Code != http.StatusOK || hits != 1 {
		t.Fatalf("normal request failed: code=%d hits=%d", rec2.Code, hits)
	}

	// log tercatat
	logs, err := st.QueryRequestLogs(10, "", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(logs) != 2 {
		t.Fatalf("expected 2 log entries, got %d", len(logs))
	}
	var blocked, allowed int
	for _, l := range logs {
		if l.Action == "block" && l.Status == http.StatusForbidden {
			blocked++
		}
		if l.Action == "allow" && l.Status == http.StatusOK {
			allowed++
		}
	}
	if blocked != 1 || allowed != 1 {
		t.Fatalf("unexpected log actions: blocked=%d allowed=%d", blocked, allowed)
	}
}

func TestUnknownHostReturns421(t *testing.T) {
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer be.Close()
	mgr, _ := setupProxy(t, []model.Upstream{{URL: be.URL, Weight: 1}})
	req := httptest.NewRequest("GET", "http://unknown.local/", nil)
	req.Host = "unknown.local"
	rec := httptest.NewRecorder()
	mgr.ServeHTTP(rec, req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Fatalf("expected 421, got %d", rec.Code)
	}
}

func TestSiteSecurityHeadersAndMaintenance(t *testing.T) {
	var hits int
	be := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		fmt.Fprint(w, "ok")
	}))
	defer be.Close()
	mgr, st := setupProxy(t, []model.Upstream{{URL: be.URL, Weight: 1}})
	sites, err := st.ListSites()
	if err != nil || len(sites) != 1 {
		t.Fatalf("ListSites: %v (len=%d)", err, len(sites))
	}
	siteID := sites[0].ID

	if err := st.SaveSiteSecurity(siteID, model.SiteSecurity{
		SecurityHeaders: true,
		HSTS:            true,
		CSP:             "default-src 'self'",
	}); err != nil {
		t.Fatalf("SaveSiteSecurity: %v", err)
	}
	if err := mgr.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	req := httptest.NewRequest("GET", "http://demo.local/", nil)
	req.Host = "demo.local"
	rec := httptest.NewRecorder()
	mgr.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || hits != 1 {
		t.Fatalf("request normal gagal: code=%d hits=%d", rec.Code, hits)
	}
	for header, want := range map[string]string{
		"X-Content-Type-Options":            "nosniff",
		"X-Frame-Options":                   "DENY",
		"Referrer-Policy":                   "strict-origin-when-cross-origin",
		"Strict-Transport-Security":         "max-age=31536000; includeSubDomains",
		"Content-Security-Policy":           "default-src 'self'",
		"Permissions-Policy":                "geolocation=(), microphone=(), camera=()",
		"X-Permitted-Cross-Domain-Policies": "none",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Fatalf("header %s = %q, ingin %q", header, got, want)
		}
	}

	// Maintenance mode: 503 dan tidak meneruskan ke backend.
	if err := st.SaveSiteSecurity(siteID, model.SiteSecurity{SecurityHeaders: true, MaintenanceMode: true}); err != nil {
		t.Fatalf("SaveSiteSecurity maintenance: %v", err)
	}
	if err := mgr.Reload(); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	req2 := httptest.NewRequest("GET", "http://demo.local/", nil)
	req2.Host = "demo.local"
	rec2 := httptest.NewRecorder()
	mgr.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("maintenance harus 503, dapat %d", rec2.Code)
	}
	if hits != 1 {
		t.Fatalf("maintenance tidak boleh meneruskan ke backend, hits=%d", hits)
	}
	if got := rec2.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("security header harus tetap dikirim saat maintenance, dapat %q", got)
	}
}
