package api

import (
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mirwaf/internal/model"
	"mirwaf/internal/store"
)

// ---------- WAF rules ----------

func (s *Server) handleListRules(w http.ResponseWriter, r *http.Request) {
	rules, err := s.store.ListRules()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat aturan")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"rules": rules})
}

func (s *Server) handleCreateRule(w http.ResponseWriter, r *http.Request) {
	var p model.WAFRule
	if err := readJSON(r, &p); err != nil {
		writeError(w, http.StatusBadRequest, "payload tidak valid")
		return
	}
	if strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.Pattern) == "" {
		writeError(w, http.StatusBadRequest, "name dan pattern wajib diisi")
		return
	}
	if p.RuleID == "" {
		p.RuleID = "CUSTOM-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	p.Builtin = false
	if p.Target == "" {
		p.Target = "all"
	}
	if p.Action == "" {
		p.Action = "block"
	}
	if p.Severity == "" {
		p.Severity = "medium"
	}
	if p.Category == "" {
		p.Category = "custom"
	}
	if err := s.store.CreateRule(&p); err != nil {
		writeError(w, http.StatusBadRequest, "gagal membuat aturan: "+err.Error())
		return
	}
	_ = s.engine.ReloadRules()
	s.audit("rule.create", p.RuleID)
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) handleUpdateRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	existing, err := s.store.GetRule(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "aturan tidak ditemukan")
		return
	}
	var p model.WAFRule
	if err := readJSON(r, &p); err != nil {
		writeError(w, http.StatusBadRequest, "payload tidak valid")
		return
	}
	existing.Name = p.Name
	existing.Category = p.Category
	existing.CVEID = p.CVEID
	existing.Description = p.Description
	existing.Pattern = p.Pattern
	existing.Target = p.Target
	existing.Method = p.Method
	existing.Action = p.Action
	existing.Severity = p.Severity
	existing.Enabled = p.Enabled
	if existing.Target == "" {
		existing.Target = "all"
	}
	if existing.Action == "" {
		existing.Action = "block"
	}
	if existing.Severity == "" {
		existing.Severity = "medium"
	}
	if err := s.store.UpdateRule(existing); err != nil {
		writeError(w, http.StatusBadRequest, "gagal memperbarui aturan")
		return
	}
	_ = s.engine.ReloadRules()
	s.audit("rule.update", existing.RuleID)
	writeJSON(w, http.StatusOK, existing)
}

func (s *Server) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	rule, err := s.store.GetRule(id)
	if err == nil && rule.Builtin {
		writeError(w, http.StatusForbidden, "aturan bawaan tidak dapat dihapus (bisa dinonaktifkan)")
		return
	}
	if err := s.store.DeleteRule(id); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menghapus aturan")
		return
	}
	_ = s.engine.ReloadRules()
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReloadRules(w http.ResponseWriter, r *http.Request) {
	if err := s.engine.ReloadRules(); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat ulang aturan")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "reloaded"})
}

// ---------- IP rules ----------

func (s *Server) handleListIPRules(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListIPRules()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat daftar IP")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ip_rules": list})
}

func (s *Server) handleCreateIPRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP        string `json:"ip"`
		ListType  string `json:"list_type"`
		Reason    string `json:"reason"`
		ExpiresIn int    `json:"expires_in_minutes"`
	}
	if err := readJSON(r, &req); err != nil || strings.TrimSpace(req.IP) == "" {
		writeError(w, http.StatusBadRequest, "IP wajib diisi")
		return
	}
	if req.ListType != "allow" {
		req.ListType = "block"
	}
	rule := &model.IPRule{IP: strings.TrimSpace(req.IP), ListType: req.ListType, Reason: req.Reason}
	if req.ExpiresIn > 0 {
		exp := time.Now().UTC().Add(time.Duration(req.ExpiresIn) * time.Minute)
		rule.ExpiresAt = &exp
	}
	if err := s.store.AddIPRule(rule); err != nil {
		writeError(w, http.StatusBadRequest, "gagal menambah IP rule: "+err.Error())
		return
	}
	_ = s.engine.ReloadIPRules()
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleDeleteIPRule(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	if err := s.store.DeleteIPRule(id); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menghapus IP rule")
		return
	}
	_ = s.engine.ReloadIPRules()
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// ---------- Request logs ----------

func (s *Server) handleListLogs(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	action := r.URL.Query().Get("action")
	q := r.URL.Query()
	var siteID int64
	if v := r.URL.Query().Get("site_id"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			siteID = n
		}
	}
	since := time.Now().UTC().Add(-24 * time.Hour)
	if v := r.URL.Query().Get("since"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			since = t
		}
	}
	offset := 0
	if v := q.Get("offset"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			offset = n
		}
	}
	f := store.RequestLogFilter{
		Limit: limit, Action: action, Since: since, SiteID: siteID, Offset: offset,
		Domain: q.Get("domain"), IP: q.Get("ip"), Severity: q.Get("severity"), Search: q.Get("q"),
	}
	logs, err := s.store.QueryRequestLogsFiltered(f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat log")
		return
	}
	total, _ := s.store.CountRequestLogs(f)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"logs": logs, "total": total, "offset": offset, "limit": limit,
	})
}

// handleExportLogs mengembalikan log dalam format CSV atau JSON.
func (s *Server) handleExportLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	since := time.Now().UTC().Add(-24 * time.Hour)
	if v := q.Get("since"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			since = t
		}
	}
	f := store.RequestLogFilter{
		Limit: 5000, Action: q.Get("action"), Since: since,
		Domain: q.Get("domain"), IP: q.Get("ip"), Severity: q.Get("severity"), Search: q.Get("q"),
	}
	if v := q.Get("site_id"); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			f.SiteID = n
		}
	}
	logs, err := s.store.QueryRequestLogsFiltered(f)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat log")
		return
	}
	if strings.EqualFold(q.Get("format"), "csv") {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="mirwaf-logs.csv"`)
		bw := csv.NewWriter(w)
		_ = bw.Write([]string{"id", "created_at", "domain", "ip", "method", "path", "status", "action", "rule_id", "severity", "latency_ms"})
		for _, l := range logs {
			_ = bw.Write([]string{
				strconv.FormatInt(l.ID, 10), l.CreatedAt.Format(time.RFC3339), l.Domain, l.IP,
				l.Method, l.Path, strconv.Itoa(l.Status), l.Action, l.RuleID, l.Severity,
				strconv.Itoa(l.LatencyMS),
			})
		}
		bw.Flush()
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="mirwaf-logs.json"`)
	writeJSON(w, http.StatusOK, map[string]interface{}{"logs": logs, "total": len(logs)})
}

// handleListAppLogs mengembalikan jejak audit aplikasi (aksi administratif
// dan peristiwa sistem), terpisah dari log trafik situs.
func (s *Server) handleListAppLogs(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	since := time.Now().UTC().Add(-7 * 24 * time.Hour)
	if v := r.URL.Query().Get("since"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			since = t
		}
	}
	logs, err := s.store.QueryRequestLogsFiltered(store.RequestLogFilter{
		Limit: limit, Since: since, AppLogs: true,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat log")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"logs": logs})
}
