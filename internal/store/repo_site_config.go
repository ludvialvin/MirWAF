package store

import (
	"database/sql"
	"encoding/json"
	"errors"

	"mirwaf/internal/model"
)

// ---------- Override aturan WAF per situs ----------

// ListSiteDisabledRules mengembalikan rule_id yang dimatikan untuk situs.
func (s *Store) ListSiteDisabledRules(siteID int64) (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT rule_id FROM site_rule_overrides WHERE site_id=?`, siteID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

// ListAllSiteDisabledRules mengembalikan map site_id -> rule_id yang dimatikan.
func (s *Store) ListAllSiteDisabledRules() (map[int64]map[string]bool, error) {
	rows, err := s.db.Query(`SELECT site_id, rule_id FROM site_rule_overrides`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]map[string]bool{}
	for rows.Next() {
		var siteID int64
		var ruleID string
		if err := rows.Scan(&siteID, &ruleID); err != nil {
			return nil, err
		}
		if out[siteID] == nil {
			out[siteID] = map[string]bool{}
		}
		out[siteID][ruleID] = true
	}
	return out, rows.Err()
}

// SetSiteRuleEnabled mengaktifkan/menonaktifkan satu aturan untuk situs.
// Aturan global yang nonaktif tidak dapat diaktifkan hanya di level situs.
func (s *Store) SetSiteRuleEnabled(siteID int64, ruleID string, enabled bool) error {
	if enabled {
		_, err := s.db.Exec(`DELETE FROM site_rule_overrides WHERE site_id=? AND rule_id=?`, siteID, ruleID)
		return err
	}
	_, err := s.db.Exec(`INSERT OR REPLACE INTO site_rule_overrides(site_id, rule_id, updated_at) VALUES(?,?,?)`,
		siteID, ruleID, now())
	return err
}

// ClearRuleOverrides menghapus semua override untuk rule_id tertentu.
func (s *Store) ClearRuleOverrides(ruleID string) error {
	_, err := s.db.Exec(`DELETE FROM site_rule_overrides WHERE rule_id=?`, ruleID)
	return err
}

// ---------- Pengaturan keamanan per situs ----------

// GetSiteSecurity mengembalikan pengaturan keamanan situs (default kosong).
func (s *Store) GetSiteSecurity(siteID int64) (model.SiteSecurity, error) {
	var sec model.SiteSecurity
	var raw string
	err := s.db.QueryRow(`SELECT settings FROM site_settings WHERE site_id=?`, siteID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return sec, nil
	}
	if err != nil {
		return sec, err
	}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &sec); err != nil {
			return model.SiteSecurity{}, err
		}
	}
	return sec, nil
}

// ListSiteSecurity mengembalikan pengaturan keamanan semua situs.
func (s *Store) ListSiteSecurity() (map[int64]model.SiteSecurity, error) {
	rows, err := s.db.Query(`SELECT site_id, settings FROM site_settings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]model.SiteSecurity{}
	for rows.Next() {
		var siteID int64
		var raw string
		if err := rows.Scan(&siteID, &raw); err != nil {
			return nil, err
		}
		var sec model.SiteSecurity
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &sec); err != nil {
				return nil, err
			}
		}
		out[siteID] = sec
	}
	return out, rows.Err()
}

// SaveSiteSecurity menyimpan pengaturan keamanan situs.
func (s *Store) SaveSiteSecurity(siteID int64, sec model.SiteSecurity) error {
	raw, err := json.Marshal(sec)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT INTO site_settings(site_id, settings, updated_at) VALUES(?,?,?)
		ON CONFLICT(site_id) DO UPDATE SET settings=excluded.settings, updated_at=excluded.updated_at`,
		siteID, string(raw), now())
	return err
}
