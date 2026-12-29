// Package model berisi struct data yang dipakai lintas layer.
package model

import "time"

type User struct {
	ID           int64     `json:"id"`
	Username     string    `json:"username"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"`
	CreatedAt    time.Time `json:"created_at"`
}

type Upstream struct {
	URL    string `json:"url"`
	Weight int    `json:"weight"`
}

type Site struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Domain     string     `json:"domain"`
	Upstreams  []Upstream `json:"upstreams"`
	SSLEnabled bool       `json:"ssl_enabled"`
	SSLCertID  *int64     `json:"ssl_cert_id,omitempty"`
	ForceHTTPS bool       `json:"force_https"`
	WAFMode    string     `json:"waf_mode"`
	CFEnabled  bool       `json:"cf_enabled"`
	CFToken    string     `json:"-"` // tidak pernah keluar ke frontend
	CFZoneID   string     `json:"cf_zone_id"`
	CFZoneName string     `json:"cf_zone_name"`
	CFProxied  bool       `json:"cf_proxied"`
	CFSettings string     `json:"cf_settings"`
	HasCFToken bool       `json:"has_cf_token"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

// SiteSecurity adalah pengaturan keamanan tambahan per situs.
type SiteSecurity struct {
	SecurityHeaders bool   `json:"security_headers"`
	HSTS            bool   `json:"hsts"`
	CSP             string `json:"csp"`
	MaintenanceMode bool   `json:"maintenance_mode"`
	// MaxBodyBytes membatasi ukuran body request per situs (0 = tidak diatur,
	// fallback ke batas default proxy).
	MaxBodyBytes int64 `json:"max_body_bytes,omitempty"`
	// AllowedMethods membatasi method HTTP yang diterima ("GET,POST,...").
	// Kosong = semua method diizinkan.
	AllowedMethods string `json:"allowed_methods,omitempty"`
	// RateLimitPerMinute mengatur ambang rate limit khusus situs
	// (0 = memakai ambang global).
	RateLimitPerMinute int `json:"rate_limit_per_minute,omitempty"`
	// BlockedIPs adalah daftar IP/CIDR yang diblokir khusus situs ini.
	BlockedIPs string `json:"blocked_ips,omitempty"`
	// AllowedIPs adalah daftar IP/CIDR yang diizinkan khusus situs ini.
	AllowedIPs string `json:"allowed_ips,omitempty"`
	// ErrorPage403/429/503 menyimpan HTML kustom halaman error per situs.
	ErrorPage403 string `json:"error_page_403,omitempty"`
	ErrorPage429 string `json:"error_page_429,omitempty"`
	ErrorPage503 string `json:"error_page_503,omitempty"`
	// UpstreamTimeoutSeconds mengatur batas waktu respons backend per situs
	// (0 = default 30 detik).
	UpstreamTimeoutSeconds int `json:"upstream_timeout_seconds,omitempty"`
	// UpstreamLBMode memilih algoritma load balancing: "" / "round_robin",
	// "least_conn", atau "sticky".
	UpstreamLBMode string `json:"upstream_lb_mode,omitempty"`
	// StickyCookieName adalah nama cookie untuk sticky session (default
	// "waf_backend").
	StickyCookieName string `json:"sticky_cookie_name,omitempty"`
}

type Certificate struct {
	ID            int64      `json:"id"`
	Name          string     `json:"name"`
	Domains       string     `json:"domains"`
	CertPEM       string     `json:"-"`
	KeyPEM        string     `json:"-"`
	Issuer        string     `json:"issuer"`
	NotBefore     *time.Time `json:"not_before,omitempty"`
	NotAfter      *time.Time `json:"not_after,omitempty"`
	AutoRenew     bool       `json:"auto_renew"`
	ACMEAccountID *int64     `json:"acme_account_id,omitempty"`
	DaysLeft      int        `json:"days_left"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

type ACMEAccount struct {
	ID           int64     `json:"id"`
	Name         string    `json:"name"`
	Email        string    `json:"email"`
	Provider     string    `json:"provider"`
	DirectoryURL string    `json:"directory_url"`
	AccountKey   string    `json:"-"`
	Registered   bool      `json:"registered"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type WAFRule struct {
	ID          int64     `json:"id"`
	RuleID      string    `json:"rule_id"`
	Name        string    `json:"name"`
	Category    string    `json:"category"`
	CVEID       string    `json:"cve_id"`
	Description string    `json:"description"`
	Pattern     string    `json:"pattern"`
	Target      string    `json:"target"`
	Method      string    `json:"method"`
	Action      string    `json:"action"`
	Severity    string    `json:"severity"`
	Enabled     bool      `json:"enabled"`
	Builtin     bool      `json:"builtin"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type IPRule struct {
	ID        int64      `json:"id"`
	IP        string     `json:"ip"`
	ListType  string     `json:"list_type"`
	Reason    string     `json:"reason"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

type RequestLog struct {
	ID        int64     `json:"id"`
	SiteID    int64     `json:"site_id"`
	Domain    string    `json:"domain"`
	IP        string    `json:"ip"`
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Status    int       `json:"status"`
	Action    string    `json:"action"`
	RuleID    string    `json:"rule_id"`
	RuleName  string    `json:"rule_name"`
	Severity  string    `json:"severity"`
	Country   string    `json:"country"`
	UserAgent string    `json:"user_agent"`
	LatencyMS int       `json:"latency_ms"`
	CreatedAt time.Time `json:"created_at"`
}

type AIProvider struct {
	ID           int64     `json:"id"`
	Name         string    `json:"name"`
	BaseURL      string    `json:"base_url"`
	APIKey       string    `json:"-"`
	HasKey       bool      `json:"has_key"`
	Model        string    `json:"model"`
	IsDefault    bool      `json:"is_default"`
	Enabled      bool      `json:"enabled"`
	ExtraHeaders string    `json:"extra_headers"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type AIInsight struct {
	ID           int64     `json:"id"`
	ProviderID   int64     `json:"provider_id"`
	Model        string    `json:"model"`
	Kind         string    `json:"kind"`
	Severity     string    `json:"severity"`
	Title        string    `json:"title"`
	Content      string    `json:"content"`
	Confidence   float64   `json:"confidence"`
	Refs         string    `json:"refs"`
	Acknowledged bool      `json:"acknowledged"`
	CreatedAt    time.Time `json:"created_at"`
}

// AIReport adalah laporan yang dihasilkan agen AI untuk satu jendela
// pemantauan. ContentJSON berisi narasi dan detail terstruktur.
type AIReport struct {
	ID          int64     `json:"id"`
	Kind        string    `json:"kind"` // interval|daily|weekly|on_demand
	PeriodStart time.Time `json:"period_start"`
	PeriodEnd   time.Time `json:"period_end"`
	Status      string    `json:"status"` // ready|error
	Severity    string    `json:"severity"`
	Title       string    `json:"title"`
	Summary     string    `json:"summary"`
	ContentJSON string    `json:"content_json"`
	ProviderID  int64     `json:"provider_id"`
	Model       string    `json:"model"`
	CreatedAt   time.Time `json:"created_at"`
}

// AgentAction adalah rekomendasi tindakan dari agen yang menunggu persetujuan
// admin. Status: pending|approved|rejected|failed.
type AgentAction struct {
	ID        int64     `json:"id"`
	ReportID  int64     `json:"report_id"`
	SiteID    int64     `json:"site_id,omitempty"`
	Kind      string    `json:"kind"` // ip_block|waf_monitor|rule_disable|other
	Title     string    `json:"title"`
	Detail    string    `json:"detail"`
	Params    string    `json:"params"` // JSON payload
	Status    string    `json:"status"`
	Result    string    `json:"result"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type CVEFeed struct {
	ID          int64      `json:"id"`
	CVEID       string     `json:"cve_id"`
	Summary     string     `json:"summary"`
	Severity    string     `json:"severity"`
	CVSS        float64    `json:"cvss"`
	PublishedAt *time.Time `json:"published_at,omitempty"`
	Source      string     `json:"source"`
	AppliedRule string     `json:"applied_rule"`
	Status      string     `json:"status"`
	CreatedAt   time.Time  `json:"created_at"`
}
