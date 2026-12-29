package api

import (
	"net/http"
	"strings"
	"time"

	"mirwaf/internal/acme"
	"mirwaf/internal/model"
	"mirwaf/internal/ssl"
)

// handleListCerts mengembalikan daftar sertifikat.
func (s *Server) handleListCerts(w http.ResponseWriter, r *http.Request) {
	certs, err := s.store.ListCertificates()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat sertifikat")
		return
	}
	// Jangan kirim PEM ke frontend
	type certView struct {
		model.Certificate
		DomainsList []string `json:"domains_list"`
	}
	out := make([]certView, 0, len(certs))
	for _, c := range certs {
		c.CertPEM, c.KeyPEM = "", ""
		dl := strings.Split(c.Domains, ",")
		clean := make([]string, 0, len(dl))
		for _, d := range dl {
			if v := strings.TrimSpace(d); v != "" {
				clean = append(clean, v)
			}
		}
		out = append(out, certView{Certificate: c, DomainsList: clean})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"certificates": out})
}

// handleCreateCert membuat entri sertifikat metadata (biasanya dari upload PEM).
func (s *Server) handleCreateCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string   `json:"name"`
		Domains   []string `json:"domains"`
		CertPEM   string   `json:"cert_pem"`
		KeyPEM    string   `json:"key_pem"`
		AutoRenew bool     `json:"auto_renew"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "payload tidak valid")
		return
	}
	if strings.TrimSpace(req.CertPEM) == "" || strings.TrimSpace(req.KeyPEM) == "" {
		writeError(w, http.StatusBadRequest, "cert_pem dan key_pem wajib diisi")
		return
	}
	if err := ssl.ValidateCertKey(req.CertPEM, req.KeyPEM); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Domains) == 0 {
		writeError(w, http.StatusBadRequest, "minimal satu domain wajib diisi")
		return
	}
	cert, err := ssl.CertModelFromPEM(defaultStr(req.Name, req.Domains[0]), req.CertPEM, req.KeyPEM, req.Domains)
	if err != nil {
		writeError(w, http.StatusBadRequest, "sertifikat tidak valid: "+err.Error())
		return
	}
	cert.AutoRenew = req.AutoRenew
	if err := s.store.CreateCertificate(cert); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menyimpan sertifikat")
		return
	}
	_ = s.ssl.Reload()
	s.audit("cert.create", cert.Domains)
	writeJSON(w, http.StatusCreated, cert)
}

func (s *Server) handleUploadCert(w http.ResponseWriter, r *http.Request) {
	s.handleCreateCert(w, r)
}

func (s *Server) handleDeleteCert(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	if err := s.store.DeleteCertificate(id); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menghapus sertifikat")
		return
	}
	_ = s.ssl.Reload()
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleRenewCert memperpanjang sertifikat yang terbit via ACME.
func (s *Server) handleRenewCert(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	cert, err := s.store.GetCertificate(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "sertifikat tidak ditemukan")
		return
	}
	if cert.ACMEAccountID == nil {
		writeError(w, http.StatusBadRequest, "sertifikat ini bukan terbitan ACME; perpanjang manual")
		return
	}
	acc, err := s.store.GetACMEAccount(*cert.ACMEAccountID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "akun ACME tidak ditemukan")
		return
	}
	domains := splitCSV(cert.Domains)
	if err := s.issueCertForDomainsRenew(r, acc, domains, cert); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.audit("cert.renew", cert.Domains)
	writeJSON(w, http.StatusOK, map[string]string{"status": "renewed"})
}

// ---------- ACME accounts ----------

func (s *Server) handleListACMEAccounts(w http.ResponseWriter, r *http.Request) {
	accounts, err := s.store.ListACMEAccounts()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat akun ACME")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"accounts": accounts})
}

func (s *Server) handleCreateACMEAccount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name         string `json:"name"`
		Email        string `json:"email"`
		Provider     string `json:"provider"`
		DirectoryURL string `json:"directory_url"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "payload tidak valid")
		return
	}
	req.Email = strings.TrimSpace(req.Email)
	if req.Email == "" {
		writeError(w, http.StatusBadRequest, "email wajib diisi")
		return
	}
	if req.Provider == "" {
		req.Provider = "letsencrypt"
	}
	if req.DirectoryURL == "" {
		if req.Provider == "letsencrypt_staging" {
			req.DirectoryURL = "https://acme-staging-v02.api.letsencrypt.org/directory"
		} else {
			req.DirectoryURL = s.cfg.ACMEDirectory
		}
	}
	acc := &model.ACMEAccount{
		Name: defaultStr(req.Name, req.Email), Email: req.Email,
		Provider: req.Provider, DirectoryURL: req.DirectoryURL,
	}
	if err := s.store.CreateACMEAccount(acc); err != nil {
		writeError(w, http.StatusBadRequest, "gagal membuat akun ACME: "+err.Error())
		return
	}
	s.audit("acme.account.create", acc.Email)
	writeJSON(w, http.StatusCreated, acc)
}

func (s *Server) handleDeleteACMEAccount(w http.ResponseWriter, r *http.Request) {
	id, ok := parseID(r, "id")
	if !ok {
		writeError(w, http.StatusBadRequest, "id tidak valid")
		return
	}
	if err := s.store.DeleteACMEAccount(id); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menghapus akun ACME")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// handleACMEIssue menerbitkan sertifikat Let's Encrypt untuk daftar domain.
func (s *Server) handleACMEIssue(w http.ResponseWriter, r *http.Request) {
	var req struct {
		AccountID int64    `json:"account_id"`
		Domains   []string `json:"domains"`
		Name      string   `json:"name"`
		AutoRenew bool     `json:"auto_renew"`
	}
	if err := readJSON(r, &req); err != nil || len(req.Domains) == 0 {
		writeError(w, http.StatusBadRequest, "account_id dan domains wajib diisi")
		return
	}
	acc, err := s.store.GetACMEAccount(req.AccountID)
	if err != nil {
		writeError(w, http.StatusNotFound, "akun ACME tidak ditemukan")
		return
	}
	clean := make([]string, 0, len(req.Domains))
	for _, d := range req.Domains {
		if v := strings.ToLower(strings.TrimSpace(d)); v != "" {
			clean = append(clean, v)
		}
	}
	if len(clean) == 0 {
		writeError(w, http.StatusBadRequest, "minimal satu domain valid")
		return
	}
	cert := &model.Certificate{
		Name: defaultStr(req.Name, clean[0]), Domains: strings.Join(clean, ","),
		Issuer: "letsencrypt", AutoRenew: req.AutoRenew, ACMEAccountID: &acc.ID,
	}
	if err := s.issueCertForDomains(r, acc, clean, cert); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.audit("acme.issue", cert.Domains)
	writeJSON(w, http.StatusCreated, cert)
}

// handleListRenewals menampilkan sertifikat yang mendekati kedaluwarsa.
func (s *Server) handleListRenewals(w http.ResponseWriter, r *http.Request) {
	due, err := s.store.DueForRenew(30)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "gagal memuat daftar perpanjangan")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"due": due})
}

// issueCertForDomains menjalankan ACME issuance lalu menyimpan hasilnya.
func (s *Server) issueCertForDomains(r *http.Request, acc *model.ACMEAccount, domains []string, cert *model.Certificate) error {
	client := &acme.Client{Store: s.acme, DirectoryURL: acc.DirectoryURL}
	// Wildcard memerlukan DNS-01: pakai token Cloudflare global bila ada.
	for _, d := range domains {
		if strings.HasPrefix(strings.TrimSpace(d), "*.") {
			if v, err := s.store.GetSetting(cfGlobalTokenKey); err == nil {
				client.DNSProvider = strings.TrimSpace(v)
			}
			break
		}
	}
	res, err := client.Obtain(acc.Email, acc.AccountKey, "", domains)
	if err != nil {
		return err
	}
	cert.CertPEM = res.CertPEM
	cert.KeyPEM = res.KeyPEM
	nb, na, issuer, err := ssl.ParseCertInfo(res.CertPEM)
	if err != nil {
		return err
	}
	cert.NotBefore, cert.NotAfter, cert.Issuer = &nb, &na, issuer
	if err := s.store.CreateCertificate(cert); err != nil {
		return err
	}
	// Simpan account key + registered status
	acc.AccountKey = res.AccountKey
	acc.Registered = true
	_ = s.store.UpdateACMEAccount(acc)
	_ = s.ssl.Reload()
	return nil
}

// issueCertForDomainsRenew dipakai untuk perpanjangan (update existing).
func (s *Server) issueCertForDomainsRenew(r *http.Request, acc *model.ACMEAccount, domains []string, cert *model.Certificate) error {
	client := &acme.Client{Store: s.acme, DirectoryURL: acc.DirectoryURL}
	// Wildcard memerlukan DNS-01: pakai token Cloudflare global bila ada.
	for _, d := range domains {
		if strings.HasPrefix(strings.TrimSpace(d), "*.") {
			if v, err := s.store.GetSetting(cfGlobalTokenKey); err == nil {
				client.DNSProvider = strings.TrimSpace(v)
			}
			break
		}
	}
	res, err := client.Obtain(acc.Email, acc.AccountKey, "", domains)
	if err != nil {
		return err
	}
	cert.CertPEM = res.CertPEM
	cert.KeyPEM = res.KeyPEM
	nb, na, issuer, err := ssl.ParseCertInfo(res.CertPEM)
	if err != nil {
		return err
	}
	cert.NotBefore, cert.NotAfter, cert.Issuer = &nb, &na, issuer
	if err := s.store.UpdateCertificate(cert); err != nil {
		return err
	}
	_ = s.ssl.Reload()
	return nil
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if v := strings.TrimSpace(p); v != "" {
			out = append(out, v)
		}
	}
	return out
}

var _ = time.Now
