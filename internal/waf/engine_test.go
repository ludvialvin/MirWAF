package waf

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"mirwaf/internal/model"
	"mirwaf/internal/store"
)

func ipRule(ip, listType string) *model.IPRule {
	return &model.IPRule{IP: ip, ListType: listType, Reason: "test"}
}

func newTestEngine(t *testing.T) *Engine {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	if _, err := st.SeedDefaultRules(); err != nil {
		t.Fatalf("seed rules: %v", err)
	}
	eng, err := NewEngine(st, "block")
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}
	return eng
}

func TestInspectDetectsAttacks(t *testing.T) {
	eng := newTestEngine(t)
	cases := []struct {
		name   string
		method string
		url    string
		body   string
		want   string // rule id prefix yang diharapkan
	}{
		{"sqli union encoded", "GET", "/search?q=1'%20UNION%20SELECT%20password%20FROM%20users--", "", "WAF-SQLI"},
		{"sqli time based", "GET", "/item?id=1%20AND%20sleep(5)", "", "WAF-SQLI"},
		{"sqli body tautologi", "POST", "/login", "user=admin&pass=' OR 1=1 --", "WAF-SQLI"},
		{"xss script", "GET", "/?q=<script>alert(1)</script>", "", "WAF-XSS"},
		{"xss event handler", "GET", "/?img=%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E", "", "WAF-XSS"},
		{"path traversal", "GET", "/files/../../etc/passwd", "", "WAF-PT"},
		{"command injection", "GET", "/ping?host=127.0.0.1;cat%20/etc/hosts", "", "WAF-CMD"},
		{"ssrf metadata", "GET", "/fetch?url=http://169.254.169.254/latest/meta-data/", "", "WAF-SSRF"},
		{"scanner user-agent", "GET", "/", "", "WAF-BOT"},
		{"env probing", "GET", "/.env", "", "WAF-BOT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var req *http.Request
			if tc.body != "" {
				req = httptest.NewRequest(tc.method, tc.url, strings.NewReader(tc.body))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			} else {
				req = httptest.NewRequest(tc.method, tc.url, nil)
			}
			if tc.name == "scanner user-agent" {
				req.Header.Set("User-Agent", "sqlmap/1.8")
			}
			m := eng.Inspect(req, "block")
			if !m.Blocked {
				t.Fatalf("expected blocked for %s, got %+v", tc.name, m)
			}
			if !strings.HasPrefix(m.RuleID, tc.want) {
				t.Fatalf("expected rule prefix %s, got %s", tc.want, m.RuleID)
			}
		})
	}
}

func TestInspectAllowsNormalRequest(t *testing.T) {
	eng := newTestEngine(t)
	req := httptest.NewRequest("POST", "/api/orders?page=2&limit=20",
		strings.NewReader(`{"name":"Budi","qty":2,"note":"tolong kirim cepat"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "Mozilla/5.0")
	m := eng.Inspect(req, "block")
	if m.Blocked {
		t.Fatalf("normal request blocked by %s", m.RuleID)
	}
	if m.Action != "allow" {
		t.Fatalf("expected allow, got %s", m.Action)
	}
}

func TestMonitorModeDoesNotBlock(t *testing.T) {
	eng := newTestEngine(t)
	req := httptest.NewRequest("GET", "/?q=<script>alert(1)</script>", nil)
	m := eng.Inspect(req, "monitor")
	if m.Blocked {
		t.Fatalf("monitor mode must not block")
	}
	if m.Action != "log" {
		t.Fatalf("expected log action in monitor mode, got %s", m.Action)
	}
	if m.RuleID == "" {
		t.Fatalf("expected rule id to still be recorded")
	}
}

func TestSiteRuleOverride(t *testing.T) {
	eng := newTestEngine(t)
	req := httptest.NewRequest("GET", "/search?q=1'%20UNION%20SELECT%20password%20FROM%20users--", nil)

	if m := eng.InspectForSite(req, 1, "block"); !m.Blocked || m.RuleID != "WAF-SQLI-001" {
		t.Fatalf("site 1 harus terblokir WAF-SQLI-001, dapat %+v", m)
	}
	if err := eng.store.SetSiteRuleEnabled(1, "WAF-SQLI-001", false); err != nil {
		t.Fatalf("SetSiteRuleEnabled: %v", err)
	}
	if err := eng.ReloadSiteRuleOverrides(); err != nil {
		t.Fatalf("ReloadSiteRuleOverrides: %v", err)
	}
	if m := eng.InspectForSite(req, 1, "block"); m.Blocked {
		t.Fatalf("site 1 harus melewati aturan yang dimatikan, dapat %+v", m)
	}
	if m := eng.InspectForSite(req, 2, "block"); !m.Blocked {
		t.Fatalf("site 2 tetap harus terblokir, dapat %+v", m)
	}
}

func TestIPBlockAndAllowList(t *testing.T) {
	eng := newTestEngine(t)
	st := eng.store
	if err := st.AddIPRule(ipRule("203.0.113.5", "block")); err != nil {
		t.Fatal(err)
	}
	if err := st.AddIPRule(ipRule("198.51.100.9", "allow")); err != nil {
		t.Fatal(err)
	}
	if err := eng.ReloadIPRules(); err != nil {
		t.Fatal(err)
	}

	blocked := httptest.NewRequest("GET", "/", nil)
	blocked.RemoteAddr = "203.0.113.5:1234"
	if m := eng.Inspect(blocked, "block"); !m.Blocked || m.RuleID != "WAF-IP-BLOCK" {
		t.Fatalf("expected IP block, got %+v", m)
	}

	allowed := httptest.NewRequest("GET", "/?q=<script>alert(1)</script>", nil)
	allowed.RemoteAddr = "198.51.100.9:1234"
	if m := eng.Inspect(allowed, "block"); m.Blocked {
		t.Fatalf("allow list must bypass rules, got %+v", m)
	}
}

func TestRateLimitBlocksBurst(t *testing.T) {
	eng := newTestEngine(t)
	eng.SetRateLimit(3, time.Minute)
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("GET", "/", nil)
		req.RemoteAddr = "192.0.2.10:9999"
		if m := eng.Inspect(req, "block"); m.Blocked {
			t.Fatalf("request %d should not be rate limited", i)
		}
	}
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "192.0.2.10:9999"
	if m := eng.Inspect(req, "block"); !m.Blocked || m.RuleID != "WAF-RATE-LIMIT" {
		t.Fatalf("expected rate limit block, got %+v", m)
	}
}
