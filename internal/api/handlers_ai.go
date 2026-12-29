package api

import (
	"context"
	"net/http"
	"strings"

	"mirwaf/internal/ai"
	"mirwaf/internal/cloudflare"
	"mirwaf/internal/model"
)

// handleListAIProviders mengembalikan daftar provider AI.
func (s *Server) handleListAIProviders(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListAIProviders()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat provider AI")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"providers": list})
}

func (s *Server) handleCreateAIProvider(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string `json:"name"`
		BaseURL      string `json:"base_url"`
		APIKey       string `json:"api_key"`
		Model        string `json:"model"`
		IsDefault    bool   `json:"is_default"`
		Enabled      bool   `json:"enabled"`
		ExtraHeaders string `json:"extra_headers"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "payload tidak valid")
		return
	}
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.BaseURL) == "" {
		writeError(w, http.StatusBadRequest, "name dan base_url wajib diisi")
		return
	}
	p := &model.AIProvider{
		Name: req.Name, BaseURL: req.BaseURL, APIKey: req.APIKey, Model: req.Model,
		IsDefault: req.IsDefault, Enabled: req.Enabled, ExtraHeaders: defaultStr(req.ExtraHeaders, "{}"),
	}
	if err := s.store.CreateAIProvider(p); err != nil {
		writeError(w, http.StatusBadRequest, "gagal menyimpan provider: "+err.Error())
		return
	}
	p.HasKey = p.APIKey != ""
	s.audit("ai.provider.create", p.Name)
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) handleUpdateAIProvider(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	existing, err := s.store.GetAIProvider(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "provider tidak ditemukan")
		return
	}
	var req struct {
		Name         string `json:"name"`
		BaseURL      string `json:"base_url"`
		APIKey       string `json:"api_key"`
		Model        string `json:"model"`
		IsDefault    bool   `json:"is_default"`
		Enabled      bool   `json:"enabled"`
		ExtraHeaders string `json:"extra_headers"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "payload tidak valid")
		return
	}
	existing.Name = req.Name
	existing.BaseURL = req.BaseURL
	existing.Model = req.Model
	existing.IsDefault = req.IsDefault
	existing.Enabled = req.Enabled
	existing.ExtraHeaders = defaultStr(req.ExtraHeaders, "{}")
	if err := s.store.UpdateAIProvider(existing); err != nil {
		writeError(w, http.StatusBadRequest, "gagal memperbarui provider")
		return
	}
	if strings.TrimSpace(req.APIKey) != "" {
		if err := s.store.UpdateAIProviderKey(id, req.APIKey); err != nil {
			writeError(w, http.StatusInternalServerError, "gagal memperbarui API key")
			return
		}
		existing.APIKey = req.APIKey
		existing.HasKey = true
	}
	s.audit("ai.provider.update", existing.Name)
	writeJSON(w, http.StatusOK, existing)
}

func (s *Server) handleDeleteAIProvider(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	if err := s.store.DeleteAIProvider(id); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menghapus provider")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleTestAIProvider(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	p, err := s.store.GetAIProvider(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "provider tidak ditemukan")
		return
	}
	client := ai.NewClient(*p)
	resp, err := client.TestConnection(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "koneksi gagal: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "response": resp})
}

func (s *Server) handleListInsights(w http.ResponseWriter, r *http.Request) {
	limit := 50
	insights, err := s.store.ListInsights(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat insight")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"insights": insights})
}

func (s *Server) handleAckInsight(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	if err := s.store.AcknowledgeInsight(id); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal acknowledge")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleDeleteInsight(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	if err := s.store.DeleteInsight(id); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menghapus insight")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleRunAIMonitor(w http.ResponseWriter, r *http.Request) {
	if s.aiMon == nil {
		writeError(w, http.StatusServiceUnavailable, "monitor AI tidak aktif")
		return
	}
	n, err := s.aiMon.RunOnce(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "analisis gagal: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "insights_created": n})
}

func (s *Server) handleAIMonitorStatus(w http.ResponseWriter, r *http.Request) {
	if s.aiMon == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"running": false, "enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, s.aiMon.Status())
}

// handleToggleAIMonitor menyalakan/mematikan monitoring AI dan menyimpan
// preferensinya sehingga status bertahan setelah restart.
func (s *Server) handleToggleAIMonitor(w http.ResponseWriter, r *http.Request) {
	if s.aiMon == nil {
		writeError(w, http.StatusServiceUnavailable, "monitor AI tidak aktif")
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := readJSON(r, &req); err != nil || req.Enabled == nil {
		writeError(w, http.StatusBadRequest, "field enabled (true/false) wajib diisi")
		return
	}
	if err := s.aiMon.SetEnabled(*req.Enabled); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menyimpan status monitoring: "+err.Error())
		return
	}
	if *req.Enabled {
		s.audit("ai.monitor.enable", "AI monitoring diaktifkan")
	} else {
		s.audit("ai.monitor.disable", "AI monitoring dinonaktifkan")
	}
	writeJSON(w, http.StatusOK, s.aiMon.Status())
}

// ---------- Cloudflare global ----------

func (s *Server) handleCFVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Token string `json:"token"`
	}
	if err := readJSON(r, &req); err != nil || strings.TrimSpace(req.Token) == "" {
		writeError(w, http.StatusBadRequest, "token wajib diisi")
		return
	}
	client := cloudflare.NewClient(strings.TrimSpace(req.Token))
	ok, err := client.VerifyToken(r.Context())
	if err != nil {
		writeError(w, http.StatusBadRequest, "verifikasi gagal: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"valid": ok})
}

func (s *Server) handleCFZones(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		writeError(w, http.StatusBadRequest, "token wajib disertakan")
		return
	}
	client := cloudflare.NewClient(token)
	zones, err := client.ListZones(r.Context())
	if err != nil {
		writeError(w, http.StatusBadGateway, "gagal memuat zona: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"zones": zones})
}

// ---------- CVE feed ----------

func (s *Server) handleListCVE(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListCVEFeeds(100)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat CVE")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"cves": list})
}

func (s *Server) handleSyncCVE(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Keyword string `json:"keyword"`
		Limit   int    `json:"limit"`
	}
	_ = readJSON(r, &req)
	n, err := ai.SyncNVD(context.Background(), s.store, req.Keyword, req.Limit)
	if err != nil {
		writeError(w, http.StatusBadGateway, "sinkronisasi CVE gagal: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"added": n, "status": "synced"})
}

// handleApplyCVE menerapkan CVE ke aturan WAF: membuat aturan baru yang
// diarahkan ke payload terkait bila ada, atau menandai sebagai diterapkan.
func (s *Server) handleApplyCVE(w http.ResponseWriter, r *http.Request) {
	cveID := r.PathValue("cve_id")
	if cveID == "" {
		writeError(w, http.StatusBadRequest, "cve_id wajib")
		return
	}
	feed, err := s.store.GetCVEFeed(cveID)
	if err != nil {
		writeError(w, http.StatusNotFound, "CVE tidak ditemukan")
		return
	}
	// Pilih pola mitigasi sesuai kelas kerentanan yang disebut pada ringkasan CVE.
	summary := strings.ToLower(feed.Summary)
	pattern := `(?i)(union.*select|<script|\.\./|/etc/passwd|php://|169\.254\.169\.254)`
	category := "cve"
	switch {
	case strings.Contains(summary, "sql injection") || strings.Contains(summary, "sqli"):
		category = "sqli"
		pattern = `(?i)(\bunion\b.{0,20}\bselect\b|\b(sleep|benchmark|pg_sleep)\s*\(|['"\s](or|and)\s+['"\d]+\s*=\s*['"\d]+|;\s*(drop|insert|update|delete)\b)`
	case strings.Contains(summary, "cross-site scripting") || strings.Contains(summary, "xss"):
		category = "xss"
		pattern = `(?i)(<\s*script\b|\bon(load|error|click|mouseover|focus|submit|change|keydown)\s*=|javascript\s*:|<\s*(iframe|object|embed|svg)\b)`
	case strings.Contains(summary, "path traversal") || strings.Contains(summary, "directory traversal"):
		category = "traversal"
		pattern = `(?i)(\.\./|\.\.\\|%2e%2e|/etc/passwd|php://(filter|input)|win\.ini|web\.config)`
	case strings.Contains(summary, "command injection") || strings.Contains(summary, "os command"):
		category = "command"
		pattern = `(?i)([;|` + "`" + `$]\s*(cat|ls|id|whoami|curl|wget|nc|bash|sh|ping)\b|(\|\||&&)\s*(id|whoami|uname|cat|ls|curl|wget|nc)\b)`
	case strings.Contains(summary, "server-side request forgery") || strings.Contains(summary, "ssrf"):
		category = "ssrf"
		pattern = `(?i)(127\.0\.0\.1|localhost|169\.254\.169\.254|metadata\.google\.internal|https?://(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)|(file|gopher|dict)://)`
	case strings.Contains(summary, "deserialization"):
		category = "rce"
		pattern = `(?i)(rO0AB|aced0005|O:\d+:"[A-Za-z_\\]+":\d+:\{)`
	}
	rule := &model.WAFRule{
		RuleID:      strings.ToUpper(cveID) + "-MITIGATION",
		Name:        "Mitigasi " + cveID,
		Category:    category,
		CVEID:       cveID,
		Severity:    severityFromCVSS(feed.CVSS),
		Description: "Aturan mitigasi dibuat dari CVE feed: " + feed.Summary,
		Pattern:     pattern,
		Target:      "all", Action: "block", Enabled: true, Builtin: false,
	}
	if existing, _ := s.store.GetRuleByRuleID(rule.RuleID); existing != nil {
		writeError(w, http.StatusConflict, "aturan untuk CVE ini sudah ada")
		return
	}
	if err := s.store.CreateRule(rule); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal membuat aturan: "+err.Error())
		return
	}
	_ = s.engine.ReloadRules()
	_ = s.store.UpdateCVEStatus(cveID, "applied", rule.RuleID)
	writeJSON(w, http.StatusCreated, rule)
}

func severityFromCVSS(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	default:
		return "low"
	}
}

// ---------- Settings ----------

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	all, err := s.store.AllSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat pengaturan")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"settings": all})
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	var req map[string]string
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "payload tidak valid")
		return
	}
	for k, v := range req {
		if err := s.store.SetSetting(k, v); err != nil {
			writeError(w, http.StatusInternalServerError, "gagal menyimpan pengaturan")
			return
		}
	}
	// Terapkan setting agen tanpa menunggu restart.
	if s.agent != nil {
		s.agent.ReloadSettings()
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}
