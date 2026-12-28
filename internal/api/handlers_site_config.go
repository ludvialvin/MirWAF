package api

import (
	"net/http"
	"strconv"
	"strings"

	"mirwaf/internal/model"
)

// handleSiteRules menampilkan seluruh aturan WAF beserta status efektifnya
// untuk satu situs (aturan global yang aktif dan tidak dimatikan di situs).
func (s *Server) handleSiteRules(w http.ResponseWriter, r *http.Request) {
	siteID, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	site, err := s.store.GetSiteByID(siteID)
	if err != nil {
		writeError(w, http.StatusNotFound, "situs tidak ditemukan")
		return
	}
	rules, err := s.store.ListRules()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat aturan")
		return
	}
	disabled, err := s.store.ListSiteDisabledRules(siteID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat aturan")
		return
	}
	type ruleView struct {
		model.WAFRule
		SiteEnabled    bool `json:"site_enabled"`
		DisabledBySite bool `json:"disabled_by_site"`
	}
	out := make([]ruleView, 0, len(rules))
	for _, rule := range rules {
		off := disabled[rule.RuleID]
		out = append(out, ruleView{
			WAFRule:        rule,
			SiteEnabled:    rule.Enabled && !off,
			DisabledBySite: off,
		})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"rules": out, "waf_mode": site.WAFMode})
}

// handleSiteRuleToggle mengaktifkan/menonaktifkan satu aturan khusus situs.
// Aturan global tetap menjadi master switch.
func (s *Server) handleSiteRuleToggle(w http.ResponseWriter, r *http.Request) {
	siteID, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	ruleID, ok := parseID(r, "ruleId")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	site, err := s.store.GetSiteByID(siteID)
	if err != nil {
		writeError(w, http.StatusNotFound, "situs tidak ditemukan")
		return
	}
	rule, err := s.store.GetRule(ruleID)
	if err != nil {
		writeError(w, http.StatusNotFound, "aturan tidak ditemukan")
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := readJSON(r, &req); err != nil || req.Enabled == nil {
		writeError(w, http.StatusBadRequest, "field enabled (true/false) wajib diisi")
		return
	}
	if err := s.store.SetSiteRuleEnabled(site.ID, rule.RuleID, *req.Enabled); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menyimpan pengaturan")
		return
	}
	if err := s.engine.ReloadSiteRuleOverrides(); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat ulang aturan")
		return
	}
	s.audit("site.rule.update", site.Domain+" "+rule.RuleID+"="+strconv.FormatBool(*req.Enabled))
	writeJSON(w, http.StatusOK, map[string]interface{}{"status": "ok", "enabled": *req.Enabled})
}

// handleGetSiteSecurity mengembalikan pengaturan keamanan tambahan situs.
func (s *Server) handleGetSiteSecurity(w http.ResponseWriter, r *http.Request) {
	siteID, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	if _, err := s.store.GetSiteByID(siteID); err != nil {
		writeError(w, http.StatusNotFound, "situs tidak ditemukan")
		return
	}
	sec, err := s.store.GetSiteSecurity(siteID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat pengaturan")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"security": sec})
}

// handleUpdateSiteSecurity menyimpan lalu menerapkan ulang pengaturan keamanan
// situs ke proxy (security headers, HSTS, CSP, maintenance mode).
func (s *Server) handleUpdateSiteSecurity(w http.ResponseWriter, r *http.Request) {
	siteID, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	site, err := s.store.GetSiteByID(siteID)
	if err != nil {
		writeError(w, http.StatusNotFound, "situs tidak ditemukan")
		return
	}
	var sec model.SiteSecurity
	if err := readJSON(r, &sec); err != nil {
		writeError(w, http.StatusBadRequest, "payload tidak valid")
		return
	}
	sec.CSP = sanitizeCSP(sec.CSP)
	if err := s.store.SaveSiteSecurity(site.ID, sec); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menyimpan pengaturan")
		return
	}
	if err := s.proxy.Reload(); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menyimpan konfigurasi")
		return
	}
	s.audit("site.security.update", site.Domain)
	writeJSON(w, http.StatusOK, map[string]interface{}{"security": sec})
}

// sanitizeCSP membuang karakter kontrol (cegah header injection) dan membatasi
// panjang nilai CSP.
func sanitizeCSP(v string) string {
	v = strings.ReplaceAll(v, "\r", " ")
	v = strings.ReplaceAll(v, "\n", " ")
	v = strings.TrimSpace(v)
	if len(v) > 4096 {
		v = v[:4096]
	}
	return v
}
