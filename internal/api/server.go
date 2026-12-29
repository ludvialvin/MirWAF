// Package api menyediakan REST API untuk dashboard WAF.
package api

import (
	"encoding/json"
	"net/http"
	"time"

	"mirwaf/internal/acme"
	"mirwaf/internal/ai"
	"mirwaf/internal/config"
	"mirwaf/internal/model"
	"mirwaf/internal/proxy"
	"mirwaf/internal/ssl"
	"mirwaf/internal/store"
	"mirwaf/internal/waf"
)

// Server memegang dependensi API.
type Server struct {
	cfg    *config.Config
	store  *store.Store
	engine *waf.Engine
	proxy  *proxy.Manager
	ssl    *ssl.Manager
	acme   *acme.HTTP01Store
	aiMon  *ai.Monitor
	agent  *ai.OperationsAgent
	mux    *http.ServeMux
	// loginLimiter membatasi percobaan login per IP (anti brute force).
	loginLimiter *loginLimiter
}

// Deps adalah dependensi untuk membangun Server.
type Deps struct {
	Cfg    *config.Config
	Store  *store.Store
	Engine *waf.Engine
	Proxy  *proxy.Manager
	SSL    *ssl.Manager
	ACME   *acme.HTTP01Store
	AIMon  *ai.Monitor
	Agent  *ai.OperationsAgent
}

// New membuat Server dan mendaftarkan seluruh route.
func New(d Deps) *Server {
	s := &Server{
		cfg: d.Cfg, store: d.Store, engine: d.Engine, proxy: d.Proxy,
		ssl: d.SSL, acme: d.ACME, aiMon: d.AIMon, agent: d.Agent, mux: http.NewServeMux(),
		loginLimiter: newLoginLimiter(10, time.Minute),
	}
	// Agen memakai executor yang sama dengan tombol persetujuan admin.
	if d.Agent != nil {
		d.Agent.SetExecutor(s.executeAgentAction)
	}
	s.routes()
	return s
}

// Handler mengembalikan handler HTTP utama API.
func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) routes() {
	// Public
	s.mux.HandleFunc("POST /api/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/logout", s.handleLogout)
	// Endpoint publik untuk healthcheck & metrik Prometheus.
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)

	// Protected API group
	api := http.NewServeMux()
	api.HandleFunc("GET /api/me", s.handleMe)
	api.HandleFunc("GET /api/users", s.handleListUsers)
	api.HandleFunc("POST /api/users", s.handleCreateUser)
	api.HandleFunc("DELETE /api/users/{id}", s.handleDeleteUser)
	api.HandleFunc("GET /api/auth/csrf", s.handleCSRFToken)
	api.HandleFunc("POST /api/me/password", s.handleChangePassword)
	api.HandleFunc("POST /api/me/2fa/setup", s.handleSetupTOTP)
	api.HandleFunc("POST /api/me/2fa/enable", s.handleEnableTOTP)
	api.HandleFunc("POST /api/me/2fa/disable", s.handleDisableTOTP)

	// Dashboard summary
	api.HandleFunc("GET /api/dashboard/summary", s.handleDashboardSummary)
	api.HandleFunc("GET /api/dashboard/timeseries", s.handleDashboardTimeseries)

	// Sites / proxy
	api.HandleFunc("GET /api/sites", s.handleListSites)
	api.HandleFunc("POST /api/sites", s.handleCreateSite)
	api.HandleFunc("GET /api/sites/{id}", s.handleGetSite)
	api.HandleFunc("PUT /api/sites/{id}", s.handleUpdateSite)
	api.HandleFunc("DELETE /api/sites/{id}", s.handleDeleteSite)
	api.HandleFunc("POST /api/sites/{id}/cloudflare", s.handleSiteCloudflareConnect)
	api.HandleFunc("POST /api/sites/{id}/cloudflare/sync", s.handleSiteCloudflareSync)
	api.HandleFunc("GET /api/sites/{id}/cloudflare/settings", s.handleSiteCloudflareSettings)
	api.HandleFunc("POST /api/sites/{id}/cloudflare/settings", s.handleSiteCloudflareUpdateSetting)
	api.HandleFunc("POST /api/sites/{id}/cloudflare/purge", s.handleSiteCloudflarePurge)

	// Konfigurasi situs: override aturan WAF & pengaturan keamanan
	api.HandleFunc("GET /api/sites/{id}/rules", s.handleSiteRules)
	api.HandleFunc("PUT /api/sites/{id}/rules/{ruleId}", s.handleSiteRuleToggle)
	api.HandleFunc("GET /api/sites/{id}/security", s.handleGetSiteSecurity)
	api.HandleFunc("PUT /api/sites/{id}/security", s.handleUpdateSiteSecurity)
	// Asisten AI kontekstual untuk konfigurasi situs.
	api.HandleFunc("POST /api/sites/{id}/ai/chat", s.handleSiteAIChat)
	api.HandleFunc("GET /api/sites/{id}/ai/chat/history", s.handleListSiteAIChatHistory)
	api.HandleFunc("DELETE /api/sites/{id}/ai/chat/history", s.handleClearSiteAIChatHistory)

	// WAF rules
	api.HandleFunc("GET /api/rules", s.handleListRules)
	api.HandleFunc("POST /api/rules", s.handleCreateRule)
	api.HandleFunc("PUT /api/rules/{id}", s.handleUpdateRule)
	api.HandleFunc("DELETE /api/rules/{id}", s.handleDeleteRule)
	api.HandleFunc("POST /api/rules/reload", s.handleReloadRules)

	// IP rules
	api.HandleFunc("GET /api/ip-rules", s.handleListIPRules)
	api.HandleFunc("POST /api/ip-rules", s.handleCreateIPRule)
	api.HandleFunc("DELETE /api/ip-rules/{id}", s.handleDeleteIPRule)

	// Request logs
	api.HandleFunc("GET /api/logs", s.handleListLogs)
	api.HandleFunc("GET /api/logs/export", s.handleExportLogs)
	api.HandleFunc("GET /api/app-logs", s.handleListAppLogs)

	// SSL certificates
	api.HandleFunc("GET /api/certificates", s.handleListCerts)
	api.HandleFunc("POST /api/certificates", s.handleCreateCert)
	api.HandleFunc("POST /api/certificates/upload", s.handleUploadCert)
	api.HandleFunc("DELETE /api/certificates/{id}", s.handleDeleteCert)
	api.HandleFunc("POST /api/certificates/{id}/renew", s.handleRenewCert)

	// ACME accounts (Let's Encrypt)
	api.HandleFunc("GET /api/acme/accounts", s.handleListACMEAccounts)
	api.HandleFunc("POST /api/acme/accounts", s.handleCreateACMEAccount)
	api.HandleFunc("DELETE /api/acme/accounts/{id}", s.handleDeleteACMEAccount)
	api.HandleFunc("POST /api/acme/issue", s.handleACMEIssue)
	api.HandleFunc("GET /api/acme/renewals", s.handleListRenewals)

	// Cloudflare global
	api.HandleFunc("POST /api/cloudflare/verify", s.handleCFVerify)
	api.HandleFunc("GET /api/cloudflare/zones", s.handleCFZones)
	api.HandleFunc("POST /api/cloudflare/token", s.handleCFGlobalToken)
	api.HandleFunc("GET /api/cloudflare/token", s.handleCFGlobalTokenStatus)
	api.HandleFunc("GET /api/cloudflare/dns", s.handleCFDNSRecords)
	api.HandleFunc("POST /api/cloudflare/dns", s.handleCFDNSCreate)
	api.HandleFunc("DELETE /api/cloudflare/dns/{recordId}", s.handleCFDNSDelete)
	api.HandleFunc("GET /api/cloudflare/waf", s.handleCFWAFStatus)
	api.HandleFunc("POST /api/rules/import/modsecurity", s.handleImportModSecurity)
	api.HandleFunc("POST /api/geoip/import", s.handleGeoIPImport)

	// AI providers & monitor
	api.HandleFunc("GET /api/ai/providers", s.handleListAIProviders)
	api.HandleFunc("POST /api/ai/providers", s.handleCreateAIProvider)
	api.HandleFunc("PUT /api/ai/providers/{id}", s.handleUpdateAIProvider)
	api.HandleFunc("DELETE /api/ai/providers/{id}", s.handleDeleteAIProvider)
	api.HandleFunc("POST /api/ai/providers/{id}/test", s.handleTestAIProvider)
	api.HandleFunc("GET /api/ai/insights", s.handleListInsights)
	api.HandleFunc("POST /api/ai/insights/{id}/ack", s.handleAckInsight)
	api.HandleFunc("DELETE /api/ai/insights/{id}", s.handleDeleteInsight)
	api.HandleFunc("POST /api/ai/monitor/run", s.handleRunAIMonitor)
	api.HandleFunc("GET /api/ai/monitor/status", s.handleAIMonitorStatus)
	api.HandleFunc("POST /api/ai/monitor/toggle", s.handleToggleAIMonitor)

	// AI operations agent: laporan & approval aksi
	api.HandleFunc("GET /api/reports", s.handleListReports)
	api.HandleFunc("GET /api/reports/{id}", s.handleGetReport)
	api.HandleFunc("GET /api/reports/{id}/pdf", s.handleReportPDF)
	api.HandleFunc("DELETE /api/reports/{id}", s.handleDeleteReport)
	api.HandleFunc("POST /api/reports/run", s.handleRunReport)
	api.HandleFunc("GET /api/agent/status", s.handleAgentStatus)
	api.HandleFunc("POST /api/agent/toggle", s.handleToggleAgent)
	api.HandleFunc("GET /api/agent/actions", s.handleListAgentActions)
	api.HandleFunc("POST /api/agent/actions/{id}/approve", s.handleApproveAgentAction)
	api.HandleFunc("POST /api/agent/actions/{id}/reject", s.handleRejectAgentAction)

	// CVE feeds
	api.HandleFunc("GET /api/cve", s.handleListCVE)
	api.HandleFunc("POST /api/cve/sync", s.handleSyncCVE)
	api.HandleFunc("POST /api/cve/{cve_id}/apply", s.handleApplyCVE)

	// Settings
	api.HandleFunc("GET /api/settings", s.handleGetSettings)
	api.HandleFunc("PUT /api/settings", s.handleUpdateSettings)
	api.HandleFunc("GET /api/backup", s.handleBackup)
	api.HandleFunc("POST /api/backup/restore", s.handleRestore)

	// Mount protected routes manually under /api/
	s.mux.Handle("/api/", s.authMiddleware(s.requireCSRFForCookie(s.requireAdmin(api))))
}

// ---------- helpers ----------

func writeJSON(w http.ResponseWriter, code int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func readJSON(r *http.Request, v interface{}) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4<<20))
	return dec.Decode(v)
}

// audit mencatat aktivitas admin ke log WAF sebagai jejak audit ringan.
func (s *Server) audit(action, detail string) {
	_ = s.store.InsertRequestLog(&model.RequestLog{
		Domain: "_dashboard", IP: "-", Method: "AUDIT", Path: action + ": " + detail,
		Action: "audit", CreatedAt: time.Now().UTC(),
	})
}
