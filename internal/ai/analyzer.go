package ai

import (
	"fmt"
	"sort"
	"time"

	"mirwaf/internal/model"
)

// Finding adalah temuan deterministik dari analyzer (tidak bergantung AI).
type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"` // info|low|medium|high|critical
	SiteID   int64  `json:"site_id,omitempty"`
	Site     string `json:"site,omitempty"`
	Title    string `json:"title"`
	Evidence string `json:"evidence"`
	Action   string `json:"action,omitempty"`
}

// AnalyzerConfig berisi ambang batas heuristik. Nilai 0 memakai default.
type AnalyzerConfig struct {
	MinRequests        int
	ErrorRateThreshold float64 // persentase 5xx / total
	BlockRateThreshold float64 // persentase blokir / total
	LatencyP95MS       int
	RuleHitsThreshold  int
	CertDaysThreshold  int
	MaxFindings        int
}

func (c AnalyzerConfig) withDefaults() AnalyzerConfig {
	if c.MinRequests <= 0 {
		c.MinRequests = 20
	}
	if c.ErrorRateThreshold <= 0 {
		c.ErrorRateThreshold = 5
	}
	if c.BlockRateThreshold <= 0 {
		c.BlockRateThreshold = 40
	}
	if c.LatencyP95MS <= 0 {
		c.LatencyP95MS = 800
	}
	if c.RuleHitsThreshold <= 0 {
		c.RuleHitsThreshold = 25
	}
	if c.CertDaysThreshold <= 0 {
		c.CertDaysThreshold = 30
	}
	if c.MaxFindings <= 0 {
		c.MaxFindings = 20
	}
	return c
}

// SiteContext adalah data konfigurasi situs yang relevan untuk analyzer.
type SiteContext struct {
	Site     model.Site
	Security model.SiteSecurity
	Cert     *model.Certificate
}

// RunAnalyzer mengevaluasi snapshot metrik dan konteks situs/cert.
func RunAnalyzer(snap MetricsSnapshot, sites []SiteContext, cfg AnalyzerConfig) []Finding {
	cfg = cfg.withDefaults()
	var out []Finding
	add := func(f Finding) { out = append(out, f) }

	if snap.Total > 0 {
		// 5xx / error backend.
		if err5 := snap.ByClass["5xx"]; err5 > 0 {
			rate := pct(err5, snap.Total)
			if err5 >= 3 && rate >= cfg.ErrorRateThreshold {
				sev := "medium"
				if rate >= cfg.ErrorRateThreshold*3 || err5 >= 50 {
					sev = "high"
				}
				add(Finding{
					Code: "backend_errors", Severity: sev, Title: "Lonjakan error 5xx / backend",
					Evidence: fmt.Sprintf("%d dari %d request (%.1f%%) berstatus 5xx, latensi p95 %dms.", err5, snap.Total, rate, snap.Latency.P95),
					Action:   "Periksa backend upstream dan health check di halaman Config situs.",
				})
			}
		}
		// Lonjakan blokir.
		if snap.Blocked > 0 {
			rate := pct(snap.Blocked, snap.Total)
			if snap.Blocked >= 10 && rate >= cfg.BlockRateThreshold {
				sev := "medium"
				if rate >= 70 {
					sev = "high"
				}
				add(Finding{
					Code: "block_spike", Severity: sev, Title: "Rasio blokir WAF tinggi",
					Evidence: fmt.Sprintf("%d dari %d request (%.1f%%) diblokir atau di-challenge, p95 %dms.", snap.Blocked, snap.Total, rate, snap.Latency.P95),
					Action:   "Tinjau aturan yang paling sering terpicu dan pertimbangkan mode monitor atau nonaktifkan rule untuk situs tertentu.",
				})
			}
		}
		// Latensi.
		if snap.Latency.P95 >= cfg.LatencyP95MS && snap.Latency.SampleCount >= 5 {
			add(Finding{
				Code: "latency_p95", Severity: "medium", Title: "Latensi request tinggi",
				Evidence: fmt.Sprintf("p95 %dms, rata-rata %.0fms, maksimum %dms (%d sampel).", snap.Latency.P95, snap.Latency.Avg, snap.Latency.Max, snap.Latency.SampleCount),
				Action:   "Periksa performa dan kesehatan backend upstream.",
			})
		}
		// Rule terlalu agresif.
		for i, r := range snap.TopRules {
			if i >= 3 {
				break
			}
			if r.Count >= cfg.RuleHitsThreshold {
				add(Finding{
					Code: "rule_aggressive", Severity: severityByCount(r.Count, cfg.RuleHitsThreshold),
					Title:    fmt.Sprintf("Aturan %s sering terpicu", r.RuleID),
					Evidence: fmt.Sprintf("%d kali dalam jendela %s (rule %q).", r.Count, snap.WindowStart.Format(time.RFC3339), r.Name),
					Action:   "Tinjau apakah rule terlalu ketat atau sedang ada serangan; verifikasi dengan log request.",
				})
			}
		}
		// Per-site spikes.
		for _, sm := range snap.Sites {
			if sm.Total < cfg.MinRequests {
				continue
			}
			if sm.BackendErr > 0 && pct(sm.BackendErr, sm.Total) >= cfg.ErrorRateThreshold && sm.BackendErr >= 3 {
				add(Finding{
					Code: "site_backend_errors", Severity: "high", SiteID: sm.SiteID, Site: sm.Domain,
					Title:    fmt.Sprintf("Error backend pada %s", sm.Domain),
					Evidence: fmt.Sprintf("%d error 5xx dari %d request (%.1f%%).", sm.BackendErr, sm.Total, pct(sm.BackendErr, sm.Total)),
					Action:   "Periksa upaya backend situs ini dan status health check.",
				})
			}
			// Lonjakan blokir pada situs tertentu (dasar usulan waf_mode_monitor).
			if sm.Blocked >= 10 && pct(sm.Blocked, sm.Total) >= cfg.BlockRateThreshold {
				sev := "medium"
				if pct(sm.Blocked, sm.Total) >= 70 {
					sev = "high"
				}
				add(Finding{
					Code: "site_block_spike", Severity: sev, SiteID: sm.SiteID, Site: sm.Domain,
					Title:    fmt.Sprintf("Rasio blokir WAF tinggi pada %s", sm.Domain),
					Evidence: fmt.Sprintf("%d dari %d request (%.1f%%) diblokir atau di-challenge.", sm.Blocked, sm.Total, pct(sm.Blocked, sm.Total)),
					Action:   "Tinjau aturan yang terpicu di situs ini; pertimbangkan mode monitor sementara untuk memastikan tidak ada false positive.",
				})
			}
			// Rule agresif pada situs tertentu (dasar untuk usulan rule_disable).
			for i, r := range sm.TopRules {
				if i >= 2 {
					break
				}
				if r.Count >= cfg.RuleHitsThreshold {
					add(Finding{
						Code: "site_rule_aggressive", Severity: severityByCount(r.Count, cfg.RuleHitsThreshold),
						SiteID: sm.SiteID, Site: sm.Domain,
						Title:    fmt.Sprintf("Aturan %s sering terpicu di %s", r.RuleID, sm.Domain),
						Evidence: fmt.Sprintf("%d kali dalam jendela %s (rule %q).", r.Count, snap.WindowStart.Format(time.RFC3339), r.Name),
						Action:   "Tinjau apakah rule terlalu ketat untuk situs ini; pertimbangkan menonaktifkan rule khusus situs tersebut.",
					})
				}
			}
		}
	} else {
		add(Finding{
			Code: "no_traffic", Severity: "info", Title: "Tidak ada trafik pada jendela ini",
			Evidence: "Collector tidak menerima request situs terdaftar selama jendela agen.",
		})
	}

	// Health backend dari health check terakhir.
	down := 0
	for _, b := range snap.Backends {
		if !b.Healthy {
			down++
			add(Finding{
				Code: "backend_unhealthy", Severity: "high", SiteID: b.SiteID, Site: b.Domain,
				Title:    fmt.Sprintf("Backend tidak sehat: %s", b.URL),
				Evidence: fmt.Sprintf("Health check TCP gagal untuk situs %s (%s).", b.Domain, b.URL),
				Action:   "Periksa layanan backend dan jaringan dari sudut pandang server WAF.",
			})
		}
	}
	_ = down

	// Konfigurasi situs & sertifikat.
	for _, sc := range sites {
		s := sc.Site
		if s.SSLEnabled && s.SSLCertID == nil {
			add(Finding{
				Code: "ssl_without_cert", Severity: "high", SiteID: s.ID, Site: s.Domain,
				Title:    fmt.Sprintf("SSL aktif tanpa sertifikat: %s", s.Domain),
				Evidence: "Site SSL enabled tetapi tidak ada sertifikat yang dipilih.",
				Action:   "Pilih sertifikat atau unggah/terbitkan Let's Encrypt di Config situs.",
			})
		}
		if s.ForceHTTPS && !s.SSLEnabled {
			add(Finding{
				Code: "force_https_without_ssl", Severity: "medium", SiteID: s.ID, Site: s.Domain,
				Title:    fmt.Sprintf("Force HTTPS tanpa SSL: %s", s.Domain),
				Evidence: "Force HTTPS aktif tetapi SSL disabled; redirect dapat mengarah ke koneksi yang gagal.",
				Action:   "Aktifkan SSL terlebih dahulu sebelum Force HTTPS.",
			})
		}
		if sc.Cert != nil && sc.Cert.NotAfter != nil {
			days := int(time.Until(*sc.Cert.NotAfter).Hours() / 24)
			if days < 0 {
				add(Finding{
					Code: "cert_expired", Severity: "critical", SiteID: s.ID, Site: s.Domain,
					Title:    fmt.Sprintf("Sertifikat expired: %s", s.Domain),
					Evidence: fmt.Sprintf("Sertifikat %s berakhir pada %s.", sc.Cert.Name, sc.Cert.NotAfter.UTC().Format("2006-01-02")),
					Action:   "Perpanjang atau ganti sertifikat segera.",
				})
			} else if days <= cfg.CertDaysThreshold {
				add(Finding{
					Code: "cert_expiring", Severity: "medium", SiteID: s.ID, Site: s.Domain,
					Title:    fmt.Sprintf("Sertifikat segera berakhir: %s (%d hari)", s.Domain, days),
					Evidence: fmt.Sprintf("Sertifikat %s berakhir pada %s.", sc.Cert.Name, sc.Cert.NotAfter.UTC().Format("2006-01-02")),
					Action:   "Aktifkan/pastikan auto-renew atau perpanjang sertifikat.",
				})
			}
		}
		if sc.Security.MaintenanceMode {
			add(Finding{
				Code: "maintenance_mode", Severity: "info", SiteID: s.ID, Site: s.Domain,
				Title:    fmt.Sprintf("Maintenance mode aktif: %s", s.Domain),
				Evidence: "Semua trafik situs dijawab 503.",
				Action:   "Matikan maintenance mode bila pemeliharaan selesai.",
			})
		}
		if !s.SSLEnabled && s.SSLCertID != nil {
			add(Finding{
				Code: "cert_selected_ssl_off", Severity: "low", SiteID: s.ID, Site: s.Domain,
				Title:    fmt.Sprintf("Sertifikat dipilih tetapi SSL nonaktif: %s", s.Domain),
				Evidence: "Sertifikat terpasang di konfigurasi tetapi SSL belum diaktifkan.",
				Action:   "Aktifkan SSL di Config situs bila memang siap melayani HTTPS.",
			})
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		return severityRank(out[i].Severity) > severityRank(out[j].Severity)
	})
	if len(out) > cfg.MaxFindings {
		out = out[:cfg.MaxFindings]
	}
	return out
}

func pct(part, total int) float64 {
	if total <= 0 {
		return 0
	}
	return float64(part) * 100 / float64(total)
}

func severityRank(s string) int {
	switch s {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	}
	return 1
}

func severityByCount(count, threshold int) string {
	ratio := float64(count) / float64(threshold)
	switch {
	case ratio >= 4:
		return "high"
	case ratio >= 2:
		return "medium"
	}
	return "low"
}
