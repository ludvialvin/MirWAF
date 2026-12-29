package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"mirwaf/internal/cloudflare"
	"mirwaf/internal/model"
)

// cfGlobalTokenKey menyimpan token Cloudflare global (terenkripsi di settings).
const cfGlobalTokenKey = "cf_global_token"

// resolveCFToken mengembalikan token Cloudflare situs bila ada, lalu token
// global (terenkripsi di settings) sebagai fallback.
func (s *Server) resolveCFToken(site *model.Site) string {
	if site != nil && strings.TrimSpace(site.CFToken) != "" {
		return site.CFToken
	}
	if v, err := s.store.GetSetting(cfGlobalTokenKey); err == nil && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return ""
}

// cfTokenAndZone menentukan token dan zone id dari query/body: ?site_id= atau
// ?zone_id= (mendukung multi-zona). Bila site_id dipakai, zona situs dipakai.
func (s *Server) cfTokenAndZone(r *http.Request) (string, string, error) {
	q := r.URL.Query()
	var zoneID string
	var token string
	if v := q.Get("site_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			return "", "", errors.New("site_id tidak valid")
		}
		site, err := s.store.GetSiteByID(id)
		if err != nil {
			return "", "", errors.New("situs tidak ditemukan")
		}
		token = s.resolveCFToken(site)
		zoneID = strings.TrimSpace(site.CFZoneID)
		if zoneID == "" {
			zoneID = strings.TrimSpace(q.Get("zone_id"))
		}
	} else {
		zoneID = strings.TrimSpace(q.Get("zone_id"))
		token = strings.TrimSpace(q.Get("token"))
		if token == "" {
			token = s.resolveCFToken(nil)
		}
	}
	if token == "" {
		return "", "", errors.New("token Cloudflare belum tersedia")
	}
	if zoneID == "" {
		return "", "", errors.New("zone_id wajib diisi atau hubungkan situs ke Cloudflare")
	}
	return token, zoneID, nil
}

// handleCFGlobalToken menyimpan token Cloudflare global (terenkripsi at-rest).
func (s *Server) handleCFGlobalToken(w http.ResponseWriter, r *http.Request) {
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
	if !ok {
		writeError(w, http.StatusBadRequest, "token Cloudflare tidak aktif")
		return
	}
	if err := s.store.SetSetting(cfGlobalTokenKey, strings.TrimSpace(req.Token)); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menyimpan token")
		return
	}
	s.audit("cloudflare.global_token.set", "token Cloudflare global disimpan")
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
}

// handleCFGlobalTokenStatus mengembalikan apakah token global sudah tersimpan.
func (s *Server) handleCFGlobalTokenStatus(w http.ResponseWriter, r *http.Request) {
	v, _ := s.store.GetSetting(cfGlobalTokenKey)
	writeJSON(w, http.StatusOK, map[string]interface{}{"has_token": strings.TrimSpace(v) != ""})
}

// handleCFDNSRecords mengembalikan DNS record untuk zona situs atau zona
// tertentu (mendukung multi-zona dengan ?zone_id=).
func (s *Server) handleCFDNSRecords(w http.ResponseWriter, r *http.Request) {
	token, zoneID, err := s.cfTokenAndZone(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	client := cloudflare.NewClient(token)
	records, err := client.ListDNSRecords(r.Context(), zoneID)
	if err != nil {
		writeError(w, http.StatusBadGateway, "gagal memuat DNS: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"records": records, "zone_id": zoneID})
}

// handleCFDNSCreate membuat record DNS baru.
func (s *Server) handleCFDNSCreate(w http.ResponseWriter, r *http.Request) {
	token, zoneID, err := s.cfTokenAndZone(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var req struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		Content string `json:"content"`
		TTL     int    `json:"ttl"`
		Proxied bool   `json:"proxied"`
	}
	if err := readJSON(r, &req); err != nil || strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.Content) == "" {
		writeError(w, http.StatusBadRequest, "name dan content wajib diisi")
		return
	}
	if req.TTL <= 0 {
		req.TTL = 1 // auto
	}
	client := cloudflare.NewClient(token)
	rec, err := client.CreateDNSRecord(r.Context(), zoneID, cloudflare.DNSRecord{
		Name: req.Name, Type: req.Type, Content: req.Content, TTL: req.TTL, Proxied: req.Proxied,
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, "gagal membuat record: "+err.Error())
		return
	}
	s.audit("cloudflare.dns.create", req.Type+" "+req.Name)
	writeJSON(w, http.StatusCreated, map[string]interface{}{"record": rec})
}

// handleCFDNSDelete menghapus record DNS.
func (s *Server) handleCFDNSDelete(w http.ResponseWriter, r *http.Request) {
	recordID := r.PathValue("recordId")
	if strings.TrimSpace(recordID) == "" {
		writeError(w, http.StatusBadRequest, "record id tidak valid")
		return
	}
	token, zoneID, err := s.cfTokenAndZone(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	client := cloudflare.NewClient(token)
	if err := client.DeleteDNSRecord(r.Context(), zoneID, recordID); err != nil {
		writeError(w, http.StatusBadGateway, "gagal menghapus record: "+err.Error())
		return
	}
	s.audit("cloudflare.dns.delete", recordID)
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// handleCFWAFStatus membaca status WAF terkelola Cloudflare untuk zona
// (zone setting + record terkelola bila ada).
func (s *Server) handleCFWAFStatus(w http.ResponseWriter, r *http.Request) {
	token, zoneID, err := s.cfTokenAndZone(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	client := cloudflare.NewClient(token)
	settings, err := client.ListZoneSettings(ctx, zoneID)
	if err != nil {
		writeError(w, http.StatusBadGateway, "gagal memuat setting WAF: "+err.Error())
		return
	}
	// Ambil setting yang relevan dengan WAF.
	out := make([]cloudflare.ZoneSetting, 0, len(settings))
	for _, st := range settings {
		if strings.Contains(strings.ToLower(st.ID), "waf") || strings.Contains(strings.ToLower(st.ID), "security") {
			out = append(out, st)
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"waf_settings": out, "zone_id": zoneID})
}
