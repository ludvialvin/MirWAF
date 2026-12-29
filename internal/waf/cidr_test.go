package waf

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCIDRBlockAndAllow(t *testing.T) {
	eng := newTestEngine(t)
	if err := eng.store.AddIPRule(ipRule("203.0.113.0/24", "block")); err != nil {
		t.Fatalf("add block cidr: %v", err)
	}
	if err := eng.store.AddIPRule(ipRule("203.0.113.5/32", "allow")); err != nil {
		t.Fatalf("add allow: %v", err)
	}
	if err := eng.ReloadIPRules(); err != nil {
		t.Fatalf("reload: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.77:1234"
	if m := eng.Inspect(req, "block"); !m.Blocked || m.RuleID != "WAF-IP-BLOCK" {
		t.Fatalf("CIDR block harus berlaku: %+v", m)
	}

	// IP yang di-allow secara spesifik menang atas CIDR block.
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.RemoteAddr = "203.0.113.5:1234"
	if m := eng.Inspect(req2, "block"); m.Blocked {
		t.Fatalf("allow spesifik harus menang atas CIDR block: %+v", m)
	}

	// IP di luar CIDR tidak terblokir.
	req3 := httptest.NewRequest(http.MethodGet, "/", nil)
	req3.RemoteAddr = "198.51.100.7:1234"
	if m := eng.Inspect(req3, "block"); m.Blocked {
		t.Fatalf("IP di luar CIDR tidak boleh terblokir: %+v", m)
	}
}

func TestCIDRAllowRange(t *testing.T) {
	eng := newTestEngine(t)
	if err := eng.store.AddIPRule(ipRule("198.51.100.0/24", "allow")); err != nil {
		t.Fatalf("add allow cidr: %v", err)
	}
	if err := eng.ReloadIPRules(); err != nil {
		t.Fatalf("reload: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/?q=<script>alert(1)</script>", nil)
	req.RemoteAddr = "198.51.100.99:1234"
	if m := eng.Inspect(req, "block"); m.Blocked {
		t.Fatalf("CIDR allow harus melewati WAF: %+v", m)
	}
}

func TestSiteRateLimitIndependent(t *testing.T) {
	eng := newTestEngine(t)
	for i := 0; i < 2; i++ {
		if eng.CheckSiteRateLimit(1, "1.2.3.4", 2) {
			t.Fatalf("hit ke-%d masih di bawah ambang", i+1)
		}
	}
	if !eng.CheckSiteRateLimit(1, "1.2.3.4", 2) {
		t.Fatalf("hit ke-3 harus melewati ambang")
	}
	// Situs lain dengan IP sama punya hitungan sendiri.
	if eng.CheckSiteRateLimit(2, "1.2.3.4", 2) {
		t.Fatalf("situs lain harus punya hitungan terpisah")
	}
	// limit 0 berarti nonaktif.
	if eng.CheckSiteRateLimit(3, "1.2.3.4", 0) {
		t.Fatalf("limit 0 harus nonaktif")
	}
}
