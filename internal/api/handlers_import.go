package api

import (
	"io"
	"net/http"
	"strings"

	"mirwaf/internal/model"
	"mirwaf/internal/waf"
)

// handleImportModSecurity mengimpor subset aturan SecRule (OWASP CRS) dari
// unggahan file teks.
func (s *Server) handleImportModSecurity(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 8<<20)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "unggah file SecRule (field 'file')")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "file wajib diunggah (field 'file')")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 8<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "gagal membaca file")
		return
	}
	parsed, err := waf.ParseModSecurity(string(data), 200)
	if err != nil {
		writeError(w, http.StatusBadRequest, "impor gagal: "+err.Error())
		return
	}
	imported := 0
	for _, p := range parsed {
		rule := &model.WAFRule{
			RuleID: p.RuleID, Name: p.Message, Category: "crs",
			Description: "Diimpor dari ModSecurity/CRS (subset)", Pattern: p.Pattern,
			Target: p.Target, Action: "block", Severity: p.Severity, Enabled: true, Builtin: false,
		}
		if err := s.store.CreateRule(rule); err != nil {
			// Duplikat rule_id dilewati.
			continue
		}
		imported++
	}
	if imported > 0 {
		_ = s.engine.ReloadRules()
	}
	s.audit("rule.import.crs", "imported="+itoa(imported))
	writeJSON(w, http.StatusOK, map[string]interface{}{"imported": imported, "parsed": len(parsed)})
}

// handleGeoIPImport mengunggah CSV GeoIP sederhana (kolom: cidr,country) dan
// menyimpannya sebagai setting untuk lookup negara di log.
func (s *Server) handleGeoIPImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16<<20)
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "unggah CSV GeoIP (field 'file')")
		return
	}
	file, _, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "file wajib diunggah (field 'file')")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 16<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "gagal membaca file")
		return
	}
	var b strings.Builder
	lines := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}
		cidr := strings.TrimSpace(parts[0])
		country := strings.ToUpper(strings.TrimSpace(parts[1]))
		if cidr == "" || country == "" {
			continue
		}
		b.WriteString(cidr + "," + country + "\n")
		lines++
		if lines >= 20000 {
			break
		}
	}
	if lines == 0 {
		writeError(w, http.StatusBadRequest, "tidak ada baris cidr,country valid")
		return
	}
	if err := s.store.SetSetting("geoip_csv", b.String()); err != nil {
		writeError(w, http.StatusInternalServerError, "gagal menyimpan data GeoIP")
		return
	}
	s.audit("geoip.import", "entries="+itoa(lines))
	writeJSON(w, http.StatusOK, map[string]interface{}{"imported": lines})
}
