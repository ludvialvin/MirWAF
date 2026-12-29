package store

import (
	"database/sql"
	"encoding/json"
	"errors"

	"mirwaf/internal/model"
)

// ---------- Sites ----------

func (s *Store) CreateSite(site *model.Site) error {
	up, _ := json.Marshal(site.Upstreams)
	ts := now()
	res, err := s.db.Exec(`INSERT INTO sites(name,domain,upstreams,ssl_enabled,ssl_cert_id,force_https,waf_mode,
		cf_enabled,cf_token,cf_zone_id,cf_zone_name,cf_proxied,cf_settings,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		site.Name, site.Domain, string(up), boolToInt(site.SSLEnabled), site.SSLCertID, boolToInt(site.ForceHTTPS), site.WAFMode,
		boolToInt(site.CFEnabled), s.encryptSecret(site.CFToken), site.CFZoneID, site.CFZoneName, boolToInt(site.CFProxied), defaultJSON(site.CFSettings, "{}"),
		ts, ts)
	if err != nil {
		return err
	}
	site.ID, _ = res.LastInsertId()
	site.CreatedAt, site.UpdatedAt = ts, ts
	site.HasCFToken = site.CFToken != ""
	return nil
}

func (s *Store) UpdateSite(site *model.Site) error {
	up, _ := json.Marshal(site.Upstreams)
	ts := now()
	// cf_token: hanya update jika field di-set secara eksplisit melalui UpdateSiteWithToken.
	_, err := s.db.Exec(`UPDATE sites SET name=?,domain=?,upstreams=?,ssl_enabled=?,ssl_cert_id=?,force_https=?,waf_mode=?,
		cf_enabled=?,cf_zone_id=?,cf_zone_name=?,cf_proxied=?,cf_settings=?,updated_at=? WHERE id=?`,
		site.Name, site.Domain, string(up), boolToInt(site.SSLEnabled), site.SSLCertID, boolToInt(site.ForceHTTPS), site.WAFMode,
		boolToInt(site.CFEnabled), site.CFZoneID, site.CFZoneName, boolToInt(site.CFProxied), defaultJSON(site.CFSettings, "{}"),
		ts, site.ID)
	if err != nil {
		return err
	}
	site.UpdatedAt = ts
	return nil
}

// UpdateSiteCFToken menyimpan token Cloudflare terenkripsi/plain sesuai parameter.
func (s *Store) UpdateSiteCFToken(siteID int64, token string) error {
	_, err := s.db.Exec(`UPDATE sites SET cf_token=?, updated_at=? WHERE id=?`, s.encryptSecret(token), now(), siteID)
	return err
}

func (s *Store) GroupBy(field string) (map[string]int, error) {
	if field != "domain" && field != "waf_mode" {
		return nil, errors.New("invalid field")
	}
	rows, err := s.db.Query(`SELECT ` + field + `, COUNT(*) FROM sites GROUP BY ` + field)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var k sql.NullString
		var c int
		if err := rows.Scan(&k, &c); err != nil {
			return nil, err
		}
		out[k.String] = c
	}
	return out, rows.Err()
}

func (s *Store) GetSiteByID(id int64) (*model.Site, error) {
	row := s.db.QueryRow(siteSelect+` WHERE id=?`, id)
	st, err := scanSite(row)
	if err != nil {
		return nil, err
	}
	s.decryptSiteToken(st)
	return st, nil
}

func (s *Store) GetSiteByDomain(domain string) (*model.Site, error) {
	row := s.db.QueryRow(siteSelect+` WHERE domain=?`, domain)
	st, err := scanSite(row)
	if err != nil {
		return nil, err
	}
	s.decryptSiteToken(st)
	return st, nil
}

func (s *Store) ListSites() ([]model.Site, error) {
	rows, err := s.db.Query(siteSelect + ` ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Site
	for rows.Next() {
		row, err := scanSiteRows(rows)
		if err != nil {
			return nil, err
		}
		s.decryptSiteToken(row)
		out = append(out, *row)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSite(id int64) error {
	_, err := s.db.Exec(`DELETE FROM sites WHERE id=?`, id)
	if err != nil {
		return err
	}
	_, _ = s.db.Exec(`DELETE FROM site_rule_overrides WHERE site_id=?`, id)
	_, _ = s.db.Exec(`DELETE FROM site_settings WHERE site_id=?`, id)
	return err
}

const siteSelect = `SELECT id,name,domain,upstreams,ssl_enabled,ssl_cert_id,force_https,waf_mode,
	cf_enabled,cf_token,cf_zone_id,cf_zone_name,cf_proxied,cf_settings,created_at,updated_at FROM sites`

type rowScanner interface{ Scan(...interface{}) error }

func scanSite(row rowScanner) (*model.Site, error) {
	return scanSiteRows(row)
}

// decryptSiteToken memulihkan token Cloudflare (bila terenkripsi).
func (s *Store) decryptSiteToken(st *model.Site) {
	if st == nil {
		return
	}
	if token, err := s.decryptSecret(st.CFToken); err == nil {
		st.CFToken = token
	}
	st.HasCFToken = st.CFToken != ""
}

func scanSiteRows(row rowScanner) (*model.Site, error) {
	var st model.Site
	var upJSON, cfSettings, token string
	var sslEnabled, forceHTTPS, cfEnabled, cfProxied int
	var certID sql.NullInt64
	if err := row.Scan(&st.ID, &st.Name, &st.Domain, &upJSON, &sslEnabled, &certID, &forceHTTPS, &st.WAFMode,
		&cfEnabled, &token, &st.CFZoneID, &st.CFZoneName, &cfProxied, &cfSettings, &st.CreatedAt, &st.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	_ = json.Unmarshal([]byte(upJSON), &st.Upstreams)
	if st.Upstreams == nil {
		st.Upstreams = []model.Upstream{}
	}
	st.SSLEnabled = sslEnabled == 1
	st.ForceHTTPS = forceHTTPS == 1
	st.CFEnabled = cfEnabled == 1
	st.CFProxied = cfProxied == 1
	st.CFSettings = cfSettings
	st.CFToken = token
	st.HasCFToken = token != ""
	if certID.Valid {
		id := certID.Int64
		st.SSLCertID = &id
	}
	return &st, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func defaultJSON(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
