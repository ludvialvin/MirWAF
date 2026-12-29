package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mirwaf/internal/model"
	"mirwaf/internal/store"
)

// handleListReports mengembalikan laporan agen terbaru.
func (s *Server) handleListReports(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	kind := strings.TrimSpace(r.URL.Query().Get("kind"))
	list, err := s.store.ListReports(limit, kind)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat laporan")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"reports": list})
}

// handleGetReport mengembalikan detail satu laporan termasuk aksi usulan.
func (s *Server) handleGetReport(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	report, err := s.store.GetReport(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "laporan tidak ditemukan")
		return
	}
	actions, _ := s.store.ListAgentActions(100, "")
	// Filter aksi berdasarkan report_id (daftar pendek; simplicity).
	var filtered []model.AgentAction
	for _, a := range actions {
		if a.ReportID == report.ID {
			filtered = append(filtered, a)
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"report": report, "actions": filtered})
}

// handleDeleteReport menghapus laporan.
func (s *Server) handleDeleteReport(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	if err := s.store.DeleteReport(id); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menghapus laporan")
		return
	}
	s.audit("report.delete", strconv.FormatInt(id, 10))
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleRunReport menjalankan siklus agen sekarang dan menyimpan laporan.
func (s *Server) handleRunReport(w http.ResponseWriter, r *http.Request) {
	if s.agent == nil {
		writeError(w, http.StatusServiceUnavailable, "agen AI tidak aktif")
		return
	}
	var req struct {
		Kind string `json:"kind"`
	}
	_ = readJSON(r, &req)
	kind := strings.TrimSpace(req.Kind)
	if kind == "" {
		kind = "on_demand"
	}
	id, err := s.agent.RunOnce(r.Context(), kind)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal membuat laporan: "+err.Error())
		return
	}
	report, _ := s.store.GetReport(id)
	s.audit("report.run", fmt.Sprintf("kind=%s id=%d", kind, id))
	writeJSON(w, http.StatusCreated, map[string]interface{}{"report": report})
}

// handleAgentStatus mengembalikan status agen operasional.
func (s *Server) handleAgentStatus(w http.ResponseWriter, r *http.Request) {
	if s.agent == nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"running": false, "enabled": false})
		return
	}
	writeJSON(w, http.StatusOK, s.agent.Status())
}

// handleToggleAgent menyalakan/mematikan agen.
func (s *Server) handleToggleAgent(w http.ResponseWriter, r *http.Request) {
	if s.agent == nil {
		writeError(w, http.StatusServiceUnavailable, "agen AI tidak aktif")
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := readJSON(r, &req); err != nil || req.Enabled == nil {
		writeError(w, http.StatusBadRequest, "field enabled (true/false) wajib diisi")
		return
	}
	if err := s.agent.SetEnabled(*req.Enabled); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menyimpan status agen: "+err.Error())
		return
	}
	if *req.Enabled {
		s.audit("ai.agent.enable", "agen AI diaktifkan")
	} else {
		s.audit("ai.agent.disable", "agen AI dinonaktifkan")
	}
	writeJSON(w, http.StatusOK, s.agent.Status())
}

// handleListAgentActions mengembalikan aksi usulan agen.
func (s *Server) handleListAgentActions(w http.ResponseWriter, r *http.Request) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list, err := s.store.ListAgentActions(limit, status)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat aksi agen")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"actions": list})
}

// handleApproveAgentAction menyetujui dan menjalankan aksi usulan agen.
func (s *Server) handleApproveAgentAction(w http.ResponseWriter, r *http.Request) {
	action, err := s.loadPendingAction(w, r)
	if err != nil {
		return
	}
	result, execErr := s.executeAgentAction(action)
	status := "approved"
	resultText := result
	if execErr != nil {
		status = "failed"
		resultText = execErr.Error()
	}
	if err := s.store.UpdateAgentActionStatus(action.ID, status, resultText); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menyimpan hasil aksi")
		return
	}
	s.audit("agent.action."+status, fmt.Sprintf("%s #%d", action.Kind, action.ID))
	updated, _ := s.store.GetAgentAction(action.ID)
	if execErr != nil {
		writeJSON(w, http.StatusBadGateway, map[string]interface{}{"action": updated, "error": resultText})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"action": updated})
}

// handleRejectAgentAction menolak aksi usulan agen.
func (s *Server) handleRejectAgentAction(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	action, err := s.store.GetAgentAction(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "aksi tidak ditemukan")
		return
	}
	if action.Status != "pending" {
		writeError(w, http.StatusConflict, "aksi sudah diproses")
		return
	}
	if err := s.store.UpdateAgentActionStatus(id, "rejected", "ditolak admin"); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menolak aksi")
		return
	}
	s.audit("agent.action.reject", fmt.Sprintf("%s #%d", action.Kind, id))
	updated, _ := s.store.GetAgentAction(id)
	writeJSON(w, http.StatusOK, map[string]interface{}{"action": updated})
}

func (s *Server) loadPendingAction(w http.ResponseWriter, r *http.Request) (*model.AgentAction, error) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return nil, fmt.Errorf("invalid id")
	}
	action, err := s.store.GetAgentAction(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "aksi tidak ditemukan")
		return nil, err
	}
	if action.Status != "pending" {
		writeError(w, http.StatusConflict, "aksi sudah diproses")
		return nil, fmt.Errorf("not pending")
	}
	return action, nil
}

// executeAgentAction menjalankan aksi yang sudah disetujui admin.
func (s *Server) executeAgentAction(action *model.AgentAction) (string, error) {
	var params map[string]interface{}
	_ = json.Unmarshal([]byte(action.Params), &params)
	switch action.Kind {
	case "ip_block":
		ip, _ := params["ip"].(string)
		if strings.TrimSpace(ip) == "" {
			return "", fmt.Errorf("parameter ip kosong")
		}
		rule := &model.IPRule{IP: strings.TrimSpace(ip), ListType: "block", Reason: "AI agent: " + action.Detail}
		if v, ok := params["expires_in_minutes"].(float64); ok && v > 0 {
			exp := time.Now().UTC().Add(time.Duration(v) * time.Minute)
			rule.ExpiresAt = &exp
		}
		if err := s.store.AddIPRule(rule); err != nil {
			return "", fmt.Errorf("gagal menambah IP rule: %w", err)
		}
		if err := s.engine.ReloadIPRules(); err != nil {
			return "", err
		}
		return "IP " + ip + " diblokir", nil
	case "waf_mode_monitor", "waf_monitor":
		if action.SiteID <= 0 {
			return "", fmt.Errorf("site_id kosong")
		}
		site, err := s.store.GetSiteByID(action.SiteID)
		if err != nil {
			return "", fmt.Errorf("situs tidak ditemukan")
		}
		mode := "monitor"
		if m, _ := params["waf_mode"].(string); m == "block" || m == "monitor" {
			mode = m
		}
		site.WAFMode = mode
		if err := s.store.UpdateSite(site); err != nil {
			return "", fmt.Errorf("gagal memperbarui situs: %w", err)
		}
		if err := s.proxy.Reload(); err != nil {
			return "", err
		}
		return fmt.Sprintf("WAF mode %s untuk %s", mode, site.Domain), nil
	case "rule_disable":
		ruleID, _ := params["rule_id"].(string)
		if strings.TrimSpace(ruleID) == "" || action.SiteID <= 0 {
			return "", fmt.Errorf("rule_id/site_id kosong")
		}
		if _, err := s.store.GetSiteByID(action.SiteID); err != nil {
			return "", fmt.Errorf("situs tidak ditemukan")
		}
		if err := s.store.SetSiteRuleEnabled(action.SiteID, strings.TrimSpace(ruleID), false); err != nil {
			return "", fmt.Errorf("gagal menonaktifkan rule: %w", err)
		}
		if err := s.engine.ReloadSiteRuleOverrides(); err != nil {
			return "", err
		}
		return "Rule " + ruleID + " dinonaktifkan untuk situs", nil
	case "backend_check":
		return "Aksi diagnosing backend tidak mengubah konfigurasi; periksa backend secara manual.", nil
	default:
		return "", fmt.Errorf("jenis aksi tidak dikenal: %s", action.Kind)
	}
}

var _ = time.Now
var _ = store.ErrNotFound
