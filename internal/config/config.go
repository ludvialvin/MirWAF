// Package config memuat konfigurasi aplikasi WAF dari environment variable.
package config

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config adalah konfigurasi global aplikasi.
type Config struct {
	// DataDir menyimpan database, sertifikat, dan kunci.
	DataDir string

	// Dashboard
	DashboardAddr string // alamat listen dashboard/API, mis. :8080
	JWTSecret     []byte
	AdminUser     string
	AdminPass     string // hanya dipakai saat seeding bila belum ada admin

	// Proxy / WAF data plane
	HTTPAddr  string // listener HTTP (biasanya redirect / challenge)
	HTTPSAddr string // listener HTTPS (terminasi TLS + proxy)
	EnableTLS bool   // aktifkan listener HTTPS

	// Mode WAF: "block" (tolak request mencurigakan) atau "monitor" (hanya catat)
	DefaultMode string

	// ACME
	ACMEEmail     string
	ACMEDirectory string
	AutoRenew     bool

	// AI monitoring
	AIMonitorEnabled  bool
	AIMonitorInterval int // detik
	// Interval agen operasional (detik). Default ikut AIMonitorInterval.
	AgentInterval      int
	AgentRetentionDays int
	AIProvider         string // provider default (nama)
	AIModel            string

	// Logging
	LogLevel string

	// DevStatic=true membaca template & aset statis langsung dari disk
	// (internal/web/...) agar perubahan saat pengembangan langsung terlihat
	// tanpa rebuild binary. Jangan aktifkan di produksi.
	DevStatic bool
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envBool(key string, def bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}

func envInt(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}

// Load membaca konfigurasi dari environment dan menyiapkan direktori data.
func Load() *Config {
	dataDir := env("WAF_DATA_DIR", "./data")
	if !filepath.IsAbs(dataDir) {
		abs, _ := filepath.Abs(dataDir)
		dataDir = abs
	}
	_ = os.MkdirAll(dataDir, 0o755)
	_ = os.MkdirAll(filepath.Join(dataDir, "certs"), 0o755)
	_ = os.MkdirAll(filepath.Join(dataDir, "accounts"), 0o755)

	secret := env("WAF_JWT_SECRET", "")
	if secret == "" {
		// Generate secret acak bila belum di-set, simpan ke file agar konsisten.
		secret = loadOrCreateSecret(filepath.Join(dataDir, "jwt.secret"))
	}

	mode := strings.ToLower(env("WAF_MODE", "block"))
	if mode != "block" && mode != "monitor" {
		mode = "block"
	}

	return &Config{
		DataDir:            dataDir,
		DashboardAddr:      env("WAF_DASHBOARD_ADDR", ":8080"),
		JWTSecret:          []byte(secret),
		AdminUser:          env("WAF_ADMIN_USER", "admin"),
		AdminPass:          env("WAF_ADMIN_PASS", "admin123"),
		HTTPAddr:           env("WAF_HTTP_ADDR", ":8081"),
		HTTPSAddr:          env("WAF_HTTPS_ADDR", ":8443"),
		EnableTLS:          envBool("WAF_ENABLE_TLS", false),
		DefaultMode:        mode,
		ACMEEmail:          env("WAF_ACME_EMAIL", ""),
		ACMEDirectory:      env("WAF_ACME_DIRECTORY", "https://acme-v02.api.letsencrypt.org/directory"),
		AutoRenew:          envBool("WAF_AUTO_RENEW", true),
		AIMonitorEnabled:   envBool("WAF_AI_MONITOR", false),
		AIMonitorInterval:  envInt("WAF_AI_INTERVAL", 300),
		AgentInterval:      envInt("WAF_AGENT_INTERVAL", 0),
		AgentRetentionDays: envInt("WAF_AGENT_RETENTION_DAYS", 90),
		AIProvider:         env("WAF_AI_PROVIDER", "openai"),
		AIModel:            env("WAF_AI_MODEL", "gpt-4o-mini"),
		LogLevel:           env("WAF_LOG_LEVEL", "info"),
		DevStatic:          envBool("WAF_DEV_STATIC", false),
	}
}

func loadOrCreateSecret(path string) string {
	if b, err := os.ReadFile(path); err == nil && len(b) > 16 {
		return strings.TrimSpace(string(b))
	}
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	seed := make([]byte, 48)
	if _, err := rand.Read(seed); err != nil {
		seed = []byte("fallback-secret-change-me-please-0123456789abcdef")
	}
	buf := make([]byte, 48)
	for i := range buf {
		buf[i] = alphabet[int(seed[i])%len(alphabet)]
	}
	s := string(buf)
	_ = os.WriteFile(path, []byte(s), 0o600)
	return s
}
