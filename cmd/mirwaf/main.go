// Command waf menjalankan dashboard/API WAF, data plane proxy (HTTP/HTTPS),
// monitoring AI aktif, dan auto-renew sertifikat Let's Encrypt.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"mirwaf/internal/acme"
	"mirwaf/internal/ai"
	"mirwaf/internal/api"
	"mirwaf/internal/config"
	"mirwaf/internal/proxy"
	"mirwaf/internal/ssl"
	"mirwaf/internal/store"
	"mirwaf/internal/waf"
	"mirwaf/internal/web"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("[mirwaf] ")

	cfg := config.Load()

	dbPath := filepath.Join(cfg.DataDir, "waf.db")
	st, err := store.Open(dbPath)
	if err != nil {
		log.Fatalf("gagal membuka database: %v", err)
	}
	defer st.Close()

	// Seeding
	if err := st.EnsureAdmin(cfg.AdminUser, cfg.AdminPass); err != nil {
		log.Printf("peringatan seeding admin: %v", err)
	}
	if n, err := st.SeedDefaultRules(); err != nil {
		log.Printf("peringatan seeding rules: %v", err)
	} else if n > 0 {
		log.Printf("memuat %d aturan WAF bawaan", n)
	}
	if n, err := st.SeedCVEFeeds(); err == nil && n > 0 {
		log.Printf("memuat %d referensi CVE ke feed", n)
	}
	if err := st.SeedAIProviderDefault(); err != nil {
		log.Printf("peringatan seeding AI provider: %v", err)
	}

	// Engine WAF
	engine, err := waf.NewEngine(st, cfg.DefaultMode)
	if err != nil {
		log.Fatalf("gagal inisialisasi engine WAF: %v", err)
	}

	// Proxy manager
	pm, err := proxy.NewManager(st, engine)
	if err != nil {
		log.Fatalf("gagal inisialisasi proxy: %v", err)
	}

	// SSL manager
	sslMgr, err := ssl.NewManager(st)
	if err != nil {
		log.Fatalf("gagal inisialisasi SSL manager: %v", err)
	}
	pm.SetCertProvider(sslMgr)

	// ACME HTTP-01 challenge store
	acmeStore := acme.NewHTTP01Store()

	// AI monitor
	aiMon := ai.NewMonitor(st, time.Duration(cfg.AIMonitorInterval)*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	aiMon.SetBaseContext(ctx)
	// Operations agent: pengumpul metrik, analyzer, laporan berkala, dan
	// usulan aksi yang menunggu persetujuan admin.
	agentInterval := cfg.AgentInterval
	if agentInterval <= 0 {
		agentInterval = cfg.AIMonitorInterval
	}
	agentCfg := ai.AgentConfig{
		Interval:      time.Duration(agentInterval) * time.Second,
		RetentionDays: cfg.AgentRetentionDays,
		AutoActions:   false,
	}
	ai.ApplyAgentSettings(st, &agentCfg)
	agent := ai.NewOperationsAgent(st, agentCfg)
	agent.SetBaseContext(ctx)
	pm.SetMetricsWithHealth(
		func(s proxy.MetricSample) {
			agent.Collector().Record(ai.RequestSample{
				SiteID: s.SiteID, Domain: s.Domain, IP: s.IP, Status: s.Status,
				Action: s.Action, RuleID: s.RuleID, RuleName: s.RuleName,
				LatencyMS: s.LatencyMS, BackendErr: s.BackendErr,
			})
		},
		func(samples []proxy.MetricBackendHealth) {
			out := make([]ai.BackendHealthSample, 0, len(samples))
			for _, s := range samples {
				out = append(out, ai.BackendHealthSample{SiteID: s.SiteID, Domain: s.Domain, URL: s.URL, Healthy: s.Healthy})
			}
			agent.Collector().RecordBackendHealth(out)
		},
	)
	aiEnabled := cfg.AIMonitorEnabled
	if v, err := st.GetSetting(ai.SettingAIMonitorEnabled); err == nil {
		if b, perr := strconv.ParseBool(v); perr == nil {
			aiEnabled = b
		}
	}
	if aiEnabled {
		aiMon.Start(ctx)
		log.Printf("AI monitoring aktif setiap %d detik", cfg.AIMonitorInterval)
	} else {
		log.Printf("AI monitoring nonaktif (dapat diaktifkan dari menu AI Monitoring)")
	}
	// Agen operasional punya preferensi on/off sendiri; bila belum pernah
	// disetel, ia mengikuti status AI monitoring.
	agentEnabled := aiEnabled
	if v, err := st.GetSetting(ai.SettingAgentEnabled); err == nil {
		if b, perr := strconv.ParseBool(v); perr == nil {
			agentEnabled = b
		}
	}
	if agentEnabled {
		agent.Start(ctx)
		log.Printf("AI operations agent aktif setiap %d detik", agentInterval)
	} else {
		log.Printf("AI operations agent nonaktif (dapat diaktifkan dari menu AI Monitoring)")
	}

	// Auto-renew sertifikat
	if cfg.AutoRenew {
		go autoRenewLoop(ctx, st, sslMgr, acmeStore)
	}

	// Health check backend proxy berkala
	pm.StartHealthCheck(ctx, 30*time.Second)

	// Evaluasi feed CVE berkala (membuat insight untuk CVE berisiko tinggi).
	ai.StartCVEWatch(ctx, st, 6*time.Hour)

	// Dashboard / API server
	apiSrv := api.New(api.Deps{
		Cfg: cfg, Store: st, Engine: engine, Proxy: pm, SSL: sslMgr, ACME: acmeStore, AIMon: aiMon, Agent: agent,
	})
	dashMux := http.NewServeMux()
	dashMux.Handle("/api/", apiSrv.Handler())
	dashMux.Handle("/healthz", apiSrv.Handler())
	dashMux.Handle("/metrics", apiSrv.Handler())
	dashMux.Handle("/", web.Handler(cfg.DevStatic))
	dashSrv := &http.Server{
		Addr:              cfg.DashboardAddr,
		Handler:           dashMux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("dashboard & API di http://0.0.0.0%s", cfg.DashboardAddr)
		if err := dashSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("dashboard server error: %v", err)
		}
	}()

	// Data plane HTTP (menyajikan ACME HTTP-01 challenge lalu proxy)
	acmeHandler := acmeStore.Handler(http.HandlerFunc(pm.ServeHTTP))
	dataHTTP := &http.Server{
		Addr: cfg.HTTPAddr,
		// h2c memungkinkan HTTP/2 cleartext di data plane.
		Handler:           h2c.NewHandler(acmeHandler, &http2.Server{}),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		log.Printf("WAF data plane (HTTP) di %s", cfg.HTTPAddr)
		if err := dataHTTP.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("data plane HTTP error: %v", err)
		}
	}()

	// Data plane HTTPS (bila diaktifkan)
	if cfg.EnableTLS {
		go func() {
			log.Printf("WAF data plane (HTTPS) di %s", cfg.HTTPSAddr)
			if err := pm.StartHTTPS(cfg.HTTPSAddr); err != nil && err != http.ErrServerClosed {
				log.Printf("data plane HTTPS error: %v", err)
			}
		}()
	}

	// Graceful shutdown
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("mematikan server...")
	cancel()
	shutdownCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = dashSrv.Shutdown(shutdownCtx)
	_ = dataHTTP.Shutdown(shutdownCtx)
}

// autoRenewLoop memeriksa sertifikat setiap 12 jam dan memperpanjang yang
// habis dalam 30 hari bila auto_renew aktif.
func autoRenewLoop(ctx context.Context, st *store.Store, sslMgr *ssl.Manager, acmeStore *acme.HTTP01Store) {
	check := func() {
		due, err := st.DueForRenew(30)
		if err != nil {
			log.Printf("[autorenew] gagal memeriksa sertifikat: %v", err)
			return
		}
		for _, cert := range due {
			if cert.ACMEAccountID == nil {
				log.Printf("[autorenew] sertifikat %s (%s) tidak punya akun ACME, dilewati", cert.Name, cert.Domains)
				continue
			}
			acc, err := st.GetACMEAccount(*cert.ACMEAccountID)
			if err != nil {
				continue
			}
			client := &acme.Client{Store: acmeStore, DirectoryURL: acc.DirectoryURL}
			res, err := client.Obtain(acc.Email, acc.AccountKey, "", splitCSV(cert.Domains))
			if err != nil {
				log.Printf("[autorenew] gagal memperpanjang %s: %v", cert.Name, err)
				continue
			}
			cert.CertPEM, cert.KeyPEM = res.CertPEM, res.KeyPEM
			if nb, na, issuer, err := ssl.ParseCertInfo(res.CertPEM); err == nil {
				cert.NotBefore, cert.NotAfter, cert.Issuer = &nb, &na, issuer
			}
			if err := st.UpdateCertificate(&cert); err != nil {
				log.Printf("[autorenew] gagal menyimpan %s: %v", cert.Name, err)
				continue
			}
			_ = sslMgr.Reload()
			log.Printf("[autorenew] sertifikat %s berhasil diperpanjang", cert.Name)
		}
	}
	check()
	ticker := time.NewTicker(12 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			check()
		}
	}
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}
