package ai

import (
	"strings"
	"testing"
	"time"

	"mirwaf/internal/model"
)

func snapWith(total, blocked int, class5xx int, rules []RuleHit, sites []SiteMetrics) MetricsSnapshot {
	return MetricsSnapshot{
		GeneratedAt: time.Now().UTC(),
		WindowStart: time.Now().UTC().Add(-5 * time.Minute),
		Total:       total,
		Blocked:     blocked,
		ByClass:     map[string]int{"2xx": total - blocked - class5xx, "4xx": blocked, "5xx": class5xx},
		Latency:     LatencyStats{P95: 120, Avg: 40, Max: 300, SampleCount: total},
		TopRules:    rules,
		Sites:       sites,
	}
}

func findCode(findings []Finding, code string) *Finding {
	for i := range findings {
		if findings[i].Code == code {
			return &findings[i]
		}
	}
	return nil
}

func TestAnalyzerDetectsBackendAndBlockSpikes(t *testing.T) {
	snap := snapWith(100, 60, 20, []RuleHit{{RuleID: "WAF-SQLI-001", Name: "UNION SELECT", Count: 40}}, nil)
	findings := RunAnalyzer(snap, nil, AnalyzerConfig{})
	if findCode(findings, "backend_errors") == nil {
		t.Fatalf("harus mendeteksi backend_errors: %+v", findings)
	}
	if findCode(findings, "block_spike") == nil {
		t.Fatalf("harus mendeteksi block_spike: %+v", findings)
	}
	f := findCode(findings, "rule_aggressive")
	if f == nil {
		t.Fatalf("harus mendeteksi rule_aggressive: %+v", findings)
	}
	if f.Severity == "" {
		t.Fatalf("severity wajib diisi")
	}
}

func TestAnalyzerQuietWindow(t *testing.T) {
	snap := snapWith(100, 2, 0, nil, nil)
	findings := RunAnalyzer(snap, nil, AnalyzerConfig{})
	for _, f := range findings {
		if f.Code == "backend_errors" || f.Code == "block_spike" || f.Code == "latency_p95" {
			t.Fatalf("jendela normal tidak boleh memicu %s: %+v", f.Code, findings)
		}
	}
}

func TestAnalyzerDetectsNoTraffic(t *testing.T) {
	findings := RunAnalyzer(MetricsSnapshot{GeneratedAt: time.Now().UTC()}, nil, AnalyzerConfig{})
	if findCode(findings, "no_traffic") == nil {
		t.Fatalf("harus melaporkan no_traffic: %+v", findings)
	}
}

func TestAnalyzerCertificateAndConfigFindings(t *testing.T) {
	expired := time.Now().UTC().Add(-24 * time.Hour)
	soon := time.Now().UTC().Add(5 * 24 * time.Hour)
	sites := []SiteContext{
		{
			Site:     model.Site{ID: 1, Domain: "expired.test", SSLEnabled: true, SSLCertID: ptrInt64(1)},
			Security: model.SiteSecurity{MaintenanceMode: true},
			Cert:     &model.Certificate{Name: "c1", NotAfter: &expired},
		},
		{
			Site: model.Site{ID: 2, Domain: "norcert.test", SSLEnabled: true},
		},
		{
			Site: model.Site{ID: 3, Domain: "soon.test", SSLEnabled: true, SSLCertID: ptrInt64(2)},
			Cert: &model.Certificate{Name: "c2", NotAfter: &soon},
		},
		{
			Site: model.Site{ID: 4, Domain: "force.test", SSLEnabled: false, ForceHTTPS: true},
		},
	}
	findings := RunAnalyzer(snapWith(50, 0, 0, nil, nil), sites, AnalyzerConfig{})
	for _, code := range []string{"cert_expired", "cert_expiring", "ssl_without_cert", "force_https_without_ssl", "maintenance_mode"} {
		if findCode(findings, code) == nil {
			t.Fatalf("harus mendeteksi %s: %+v", code, findings)
		}
	}
}

func TestAnalyzerDetectsUnhealthyBackend(t *testing.T) {
	snap := snapWith(50, 0, 0, nil, nil)
	snap.Backends = []BackendHealthInfo{{SiteID: 1, Domain: "a.test", URL: "http://a", Healthy: false}}
	findings := RunAnalyzer(snap, nil, AnalyzerConfig{})
	if findCode(findings, "backend_unhealthy") == nil {
		t.Fatalf("harus mendeteksi backend_unhealthy: %+v", findings)
	}
}

func TestAnalyzerSiteRuleFindingCarriesSiteID(t *testing.T) {
	snap := snapWith(80, 10, 0, nil, []SiteMetrics{
		{SiteID: 7, Domain: "shop.test", Total: 60, Blocked: 10, TopRules: []RuleHit{{RuleID: "WAF-XSS-001", Name: "XSS", Count: 40}}},
	})
	findings := RunAnalyzer(snap, nil, AnalyzerConfig{})
	f := findCode(findings, "site_rule_aggressive")
	if f == nil {
		t.Fatalf("harus mendeteksi site_rule_aggressive: %+v", findings)
	}
	if f.SiteID != 7 {
		t.Fatalf("site_id = %d, ingin 7", f.SiteID)
	}
	proposals := buildActionProposals(snap, findings, nil)
	var found bool
	for _, p := range proposals {
		if p.Kind == "rule_disable" {
			found = true
			if p.SiteID != 7 {
				t.Fatalf("proposal site_id = %d, ingin 7", p.SiteID)
			}
			if p.Params["rule_id"] != "WAF-XSS-001" {
				t.Fatalf("proposal rule_id = %v", p.Params["rule_id"])
			}
		}
	}
	if !found {
		t.Fatalf("harus ada usulan rule_disable: %+v", proposals)
	}
}

func TestHeuristicNarrativeMentionsSections(t *testing.T) {
	snap := snapWith(100, 40, 10, nil, nil)
	findings := RunAnalyzer(snap, nil, AnalyzerConfig{})
	text := heuristicNarrative(snap, findings)
	for _, want := range []string{"RINGKASAN", "TEMUAN PENTING", "REKOMENDASI"} {
		if !strings.Contains(text, want) {
			t.Fatalf("narasi harus memuat %s:\n%s", want, text)
		}
	}
}

func TestExtractRuleID(t *testing.T) {
	if got := extractRuleID("Aturan WAF-SQLI-001 sering terpicu"); got != "WAF-SQLI-001" {
		t.Fatalf("extractRuleID = %q", got)
	}
	if got := extractRuleID("tidak ada rule"); got != "" {
		t.Fatalf("extractRuleID harus kosong, dapat %q", got)
	}
}

func ptrInt64(v int64) *int64 { return &v }
