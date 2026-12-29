package store

import (
	"database/sql"
	"errors"

	"mirwaf/internal/model"
)

// ---------- AI providers ----------

const aiProvSelect = `SELECT id,name,base_url,api_key,model,is_default,enabled,extra_headers,created_at,updated_at FROM ai_providers`

func (s *Store) CreateAIProvider(p *model.AIProvider) error {
	ts := now()
	res, err := s.db.Exec(`INSERT INTO ai_providers(name,base_url,api_key,model,is_default,enabled,extra_headers,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?)`,
		p.Name, p.BaseURL, s.encryptSecret(p.APIKey), p.Model, boolToInt(p.IsDefault), boolToInt(p.Enabled), defaultJSON(p.ExtraHeaders, "{}"), ts, ts)
	if err != nil {
		return err
	}
	p.ID, _ = res.LastInsertId()
	p.CreatedAt, p.UpdatedAt = ts, ts
	if p.IsDefault {
		_, _ = s.db.Exec(`UPDATE ai_providers SET is_default=0 WHERE id<>?`, p.ID)
	}
	return nil
}

func (s *Store) UpdateAIProvider(p *model.AIProvider) error {
	ts := now()
	_, err := s.db.Exec(`UPDATE ai_providers SET name=?,base_url=?,model=?,is_default=?,enabled=?,extra_headers=?,updated_at=? WHERE id=?`,
		p.Name, p.BaseURL, p.Model, boolToInt(p.IsDefault), boolToInt(p.Enabled), defaultJSON(p.ExtraHeaders, "{}"), ts, p.ID)
	if err != nil {
		return err
	}
	if p.IsDefault {
		_, _ = s.db.Exec(`UPDATE ai_providers SET is_default=0 WHERE id<>?`, p.ID)
	}
	return nil
}

func (s *Store) UpdateAIProviderKey(id int64, key string) error {
	_, err := s.db.Exec(`UPDATE ai_providers SET api_key=?, updated_at=? WHERE id=?`, s.encryptSecret(key), now(), id)
	return err
}

func (s *Store) GetAIProvider(id int64) (*model.AIProvider, error) {
	row := s.db.QueryRow(aiProvSelect+` WHERE id=?`, id)
	return s.scanAIProvDecrypt(row)
}

func (s *Store) GetDefaultAIProvider() (*model.AIProvider, error) {
	row := s.db.QueryRow(aiProvSelect + ` WHERE is_default=1 AND enabled=1 LIMIT 1`)
	p, err := s.scanAIProvDecrypt(row)
	if errors.Is(err, ErrNotFound) {
		// fallback: provider enabled pertama
		row2 := s.db.QueryRow(aiProvSelect + ` WHERE enabled=1 ORDER BY id ASC LIMIT 1`)
		return s.scanAIProvDecrypt(row2)
	}
	return p, err
}

func (s *Store) ListAIProviders() ([]model.AIProvider, error) {
	rows, err := s.db.Query(aiProvSelect + ` ORDER BY is_default DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AIProvider
	for rows.Next() {
		p, err := s.scanAIProvDecrypt(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *p)
	}
	return out, rows.Err()
}

func (s *Store) DeleteAIProvider(id int64) error {
	_, err := s.db.Exec(`DELETE FROM ai_providers WHERE id=?`, id)
	return err
}

func (s *Store) scanAIProvDecrypt(row rowScanner) (*model.AIProvider, error) {
	p, err := scanAIProv(row)
	if err != nil {
		return nil, err
	}
	if key, derr := s.decryptSecret(p.APIKey); derr == nil {
		p.APIKey = key
	}
	p.HasKey = p.APIKey != ""
	return p, nil
}

func scanAIProv(row rowScanner) (*model.AIProvider, error) {
	var p model.AIProvider
	var def, en int
	if err := row.Scan(&p.ID, &p.Name, &p.BaseURL, &p.APIKey, &p.Model, &def, &en, &p.ExtraHeaders, &p.CreatedAt, &p.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	p.IsDefault = def == 1
	p.Enabled = en == 1
	p.HasKey = p.APIKey != ""
	return &p, nil
}

// ---------- AI insights ----------

const insightSelect = `SELECT id,provider_id,model,kind,severity,title,content,confidence,refs,acknowledged,created_at FROM ai_insights`

func (s *Store) CreateInsight(i *model.AIInsight) error {
	if i.CreatedAt.IsZero() {
		i.CreatedAt = now()
	}
	res, err := s.db.Exec(`INSERT INTO ai_insights(provider_id,model,kind,severity,title,content,confidence,refs,acknowledged,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		i.ProviderID, i.Model, i.Kind, i.Severity, i.Title, i.Content, i.Confidence, i.Refs, boolToInt(i.Acknowledged), i.CreatedAt)
	if err != nil {
		return err
	}
	i.ID, _ = res.LastInsertId()
	return nil
}

func (s *Store) ListInsights(limit int) ([]model.AIInsight, error) {
	rows, err := s.db.Query(insightSelect+` ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AIInsight
	for rows.Next() {
		i, err := scanInsight(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *i)
	}
	return out, rows.Err()
}

func (s *Store) AcknowledgeInsight(id int64) error {
	_, err := s.db.Exec(`UPDATE ai_insights SET acknowledged=1 WHERE id=?`, id)
	return err
}

func (s *Store) DeleteInsight(id int64) error {
	_, err := s.db.Exec(`DELETE FROM ai_insights WHERE id=?`, id)
	return err
}

func scanInsight(row rowScanner) (*model.AIInsight, error) {
	var i model.AIInsight
	var ack int
	if err := row.Scan(&i.ID, &i.ProviderID, &i.Model, &i.Kind, &i.Severity, &i.Title, &i.Content, &i.Confidence, &i.Refs, &ack, &i.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	i.Acknowledged = ack == 1
	return &i, nil
}

// ---------- CVE feeds ----------

const cveSelect = `SELECT id,cve_id,summary,severity,cvss,published_at,source,applied_rule,status,created_at FROM cve_feeds`

func (s *Store) UpsertCVEFeed(c *model.CVEFeed) error {
	ts := now()
	_, err := s.db.Exec(`INSERT INTO cve_feeds(cve_id,summary,severity,cvss,published_at,source,applied_rule,status,created_at)
		VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(cve_id) DO UPDATE SET summary=excluded.summary, severity=excluded.severity, cvss=excluded.cvss,
		  published_at=excluded.published_at, source=excluded.source`,
		c.CVEID, c.Summary, c.Severity, c.CVSS, nullTime(c.PublishedAt), c.Source, c.AppliedRule, defaultString(c.Status, "new"), ts)
	return err
}

func (s *Store) ListCVEFeeds(limit int) ([]model.CVEFeed, error) {
	rows, err := s.db.Query(cveSelect+` ORDER BY published_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.CVEFeed
	for rows.Next() {
		var c model.CVEFeed
		var pub sql.NullTime
		if err := rows.Scan(&c.ID, &c.CVEID, &c.Summary, &c.Severity, &c.CVSS, &pub, &c.Source, &c.AppliedRule, &c.Status, &c.CreatedAt); err != nil {
			return nil, err
		}
		if pub.Valid {
			t := pub.Time
			c.PublishedAt = &t
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) UpdateCVEStatus(cveID, status, appliedRule string) error {
	_, err := s.db.Exec(`UPDATE cve_feeds SET status=?, applied_rule=? WHERE cve_id=?`, status, appliedRule, cveID)
	return err
}

func defaultString(v, d string) string {
	if v == "" {
		return d
	}
	return v
}
