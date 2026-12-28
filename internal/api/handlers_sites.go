package api

import (
	"net/http"
	"strings"

	"mirwaf/internal/cloudflare"
	"mirwaf/internal/model"
)

// sitePayload adalah payload create/update situs.
type sitePayload struct {
	Name       string           `json:"name"`
	Domain     string           `json:"domain"`
	Upstreams  []model.Upstream `json:"upstreams"`
	SSLEnabled bool             `json:"ssl_enabled"`
	SSLCertID  *int64           `json:"ssl_cert_id"`
	ForceHTTPS bool             `json:"force_https"`
	WAFMode    string           `json:"waf_mode"`
}

func (s *Server) handleListSites(w http.ResponseWriter, r *http.Request) {
	sites, err := s.store.ListSites()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat situs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"sites": sites})
}

func (s *Server) handleGetSite(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	site, err := s.store.GetSiteByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "situs tidak ditemukan")
		return
	}
	writeJSON(w, http.StatusOK, site)
}

func (s *Server) handleCreateSite(w http.ResponseWriter, r *http.Request) {
	var p sitePayload
	if err := readJSON(r, &p); err != nil {
		writeError(w, http.StatusBadRequest, "payload tidak valid")
		return
	}
	if err := validateSitePayload(&p); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	site := &model.Site{
		Name: p.Name, Domain: p.Domain, Upstreams: p.Upstreams, SSLEnabled: p.SSLEnabled,
		SSLCertID: p.SSLCertID, ForceHTTPS: p.ForceHTTPS, WAFMode: defaultMode(p.WAFMode),
		// Konfigurasi Cloudflare tidak diatur dari form situs; gunakan
		// endpoint /api/sites/{id}/cloudflare di menu Cloudflare.
		CFSettings: "{}",
	}
	if err := s.store.CreateSite(site); err != nil {
		writeError(w, http.StatusBadRequest, "gagal membuat situs (domain mungkin sudah ada): "+err.Error())
		return
	}
	_ = s.proxy.Reload()
	s.audit("site.create", site.Domain)
	writeJSON(w, http.StatusCreated, site)
}

func (s *Server) handleUpdateSite(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	existing, err := s.store.GetSiteByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "situs tidak ditemukan")
		return
	}
	var p sitePayload
	if err := readJSON(r, &p); err != nil {
		writeError(w, http.StatusBadRequest, "payload tidak valid")
		return
	}
	if err := validateSitePayload(&p); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	existing.Name = p.Name
	existing.Domain = p.Domain
	existing.Upstreams = p.Upstreams
	existing.SSLEnabled = p.SSLEnabled
	existing.SSLCertID = p.SSLCertID
	existing.ForceHTTPS = p.ForceHTTPS
	existing.WAFMode = defaultMode(p.WAFMode)
	if err := s.store.UpdateSite(existing); err != nil {
		writeError(w, http.StatusBadRequest, "gagal memperbarui situs: "+err.Error())
		return
	}
	_ = s.proxy.Reload()
	_ = s.ssl.Reload()
	s.audit("site.update", existing.Domain)
	writeJSON(w, http.StatusOK, existing)
}

func (s *Server) handleDeleteSite(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	if err := s.store.DeleteSite(id); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menghapus situs")
		return
	}
	_ = s.proxy.Reload()
	_ = s.ssl.Reload()
	s.audit("site.delete", strconvID(id))
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func validateSitePayload(p *sitePayload) error {
	p.Name = strings.TrimSpace(p.Name)
	p.Domain = strings.ToLower(strings.TrimSpace(p.Domain))
	if p.Name == "" {
		return errStr("nama situs wajib diisi")
	}
	if p.Domain == "" {
		return errStr("domain wajib diisi")
	}
	if len(p.Upstreams) == 0 {
		return errStr("minimal satu backend upstream wajib diisi")
	}
	clean := make([]model.Upstream, 0, len(p.Upstreams))
	for _, u := range p.Upstreams {
		u.URL = strings.TrimSpace(u.URL)
		if u.URL == "" {
			continue
		}
		if u.Weight <= 0 {
			u.Weight = 1
		}
		clean = append(clean, u)
	}
	if len(clean) == 0 {
		return errStr("minimal satu backend valid diperlukan")
	}
	p.Upstreams = clean
	if p.WAFMode != "block" && p.WAFMode != "monitor" {
		p.WAFMode = "block"
	}
	return nil
}

func defaultMode(m string) string {
	if m == "monitor" {
		return "monitor"
	}
	return "block"
}

func defaultStr(v, d string) string {
	if strings.TrimSpace(v) == "" {
		return d
	}
	return v
}

// ---------- Cloudflare per-site ----------

// handleSiteCloudflareConnect menghubungkan situs ke zona Cloudflare memakai token.
func (s *Server) handleSiteCloudflareConnect(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	site, err := s.store.GetSiteByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "situs tidak ditemukan")
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	_ = readJSON(r, &req)
	token := strings.TrimSpace(req.Token)
	if token == "" {
		token = site.CFToken
	}
	if token == "" {
		writeError(w, http.StatusBadRequest, "token Cloudflare wajib diisi")
		return
	}
	cfClient := cloudflare.NewClient(token)
	ctx := r.Context()
	okTok, err := cfClient.VerifyToken(ctx)
	if err != nil {
		writeError(w, http.StatusBadRequest, "verifikasi token gagal: "+err.Error())
		return
	}
	if !okTok {
		writeError(w, http.StatusBadRequest, "token Cloudflare tidak aktif")
		return
	}
	zone, err := cfClient.GetZoneByName(ctx, site.Domain)
	if err != nil {
		// coba apex domain
		apex := apexDomain(site.Domain)
		zone, err = cfClient.GetZoneByName(ctx, apex)
	}
	if err != nil {
		writeError(w, http.StatusNotFound, "zona Cloudflare tidak ditemukan untuk domain ini: "+err.Error())
		return
	}
	site.CFEnabled = true
	site.CFZoneID = zone.ID
	site.CFZoneName = zone.Name
	site.CFToken = token
	site.HasCFToken = true
	if err := s.store.UpdateSite(site); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menyimpan konfigurasi")
		return
	}
	_ = s.store.UpdateSiteCFToken(site.ID, token)
	s.audit("site.cf.connect", site.Domain+" -> "+zone.Name)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "connected", "zone": zone,
	})
}

// handleSiteCloudflareSync menyalin konfigurasi Cloudflare (SSL, min TLS, WAF, proxied).
func (s *Server) handleSiteCloudflareSync(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	site, err := s.store.GetSiteByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "situs tidak ditemukan")
		return
	}
	if site.CFZoneID == "" || site.CFToken == "" {
		writeError(w, http.StatusBadRequest, "situs belum terhubung ke Cloudflare")
		return
	}
	cfClient := cloudflare.NewClient(site.CFToken)
	ctx := r.Context()
	settings, err := cfClient.ListZoneSettings(ctx, site.CFZoneID)
	if err != nil {
		writeError(w, http.StatusBadGateway, "gagal mengambil setting Cloudflare: "+err.Error())
		return
	}
	records, _ := cfClient.ListDNSRecords(ctx, site.CFZoneID)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"settings":    settings,
		"dns_records": records,
	})
}

// handleSiteCloudflareSettings mengembalikan setting zona.
func (s *Server) handleSiteCloudflareSettings(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	site, err := s.store.GetSiteByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "situs tidak ditemukan")
		return
	}
	if site.CFZoneID == "" || site.CFToken == "" {
		writeError(w, http.StatusBadRequest, "situs belum terhubung ke Cloudflare")
		return
	}
	cfClient := cloudflare.NewClient(site.CFToken)
	settings, err := cfClient.ListZoneSettings(r.Context(), site.CFZoneID)
	if err != nil {
		writeError(w, http.StatusBadGateway, "gagal mengambil setting: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"settings": settings})
}

// handleSiteCloudflareUpdateSetting mengubah satu setting zona.
func (s *Server) handleSiteCloudflareUpdateSetting(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	site, err := s.store.GetSiteByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "situs tidak ditemukan")
		return
	}
	if site.CFZoneID == "" || site.CFToken == "" {
		writeError(w, http.StatusBadRequest, "situs belum terhubung ke Cloudflare")
		return
	}
	var req struct {
		Setting string      `json:"setting"`
		Value   interface{} `json:"value"`
	}
	if err := readJSON(r, &req); err != nil || req.Setting == "" {
		writeError(w, http.StatusBadRequest, "setting dan value wajib diisi")
		return
	}
	cfClient := cloudflare.NewClient(site.CFToken)
	val, err := cfClient.UpdateZoneSetting(r.Context(), site.CFZoneID, req.Setting, req.Value)
	if err != nil {
		writeError(w, http.StatusBadGateway, "gagal mengubah setting: "+err.Error())
		return
	}
	s.audit("site.cf.setting", site.Domain+" "+req.Setting)
	writeJSON(w, http.StatusOK, map[string]interface{}{"setting": req.Setting, "value": val})
}

// handleSiteCloudflarePurge membersihkan cache.
func (s *Server) handleSiteCloudflarePurge(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	site, err := s.store.GetSiteByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "situs tidak ditemukan")
		return
	}
	if site.CFZoneID == "" || site.CFToken == "" {
		writeError(w, http.StatusBadRequest, "situs belum terhubung ke Cloudflare")
		return
	}
	cfClient := cloudflare.NewClient(site.CFToken)
	if err := cfClient.PurgeCache(r.Context(), site.CFZoneID); err != nil {
		writeError(w, http.StatusBadGateway, "gagal purge cache: "+err.Error())
		return
	}
	s.audit("site.cf.purge", site.Domain)
	writeJSON(w, http.StatusOK, map[string]string{"status": "purged"})
}

func apexDomain(d string) string {
	parts := strings.Split(strings.ToLower(d), ".")
	if len(parts) <= 2 {
		return strings.ToLower(d)
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

func strconvID(id int64) string {
	return int64ToString(id)
}

func int64ToString(id int64) string {
	if id == 0 {
		return "0"
	}
	neg := id < 0
	if neg {
		id = -id
	}
	var buf [20]byte
	i := len(buf)
	for id > 0 {
		i--
		buf[i] = byte('0' + id%10)
		id /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

type errStr string

func (e errStr) Error() string { return string(e) }
