package store

import (
	"database/sql"
	"errors"
	"time"

	"mirwaf/internal/model"
)

// ---------- WAF rules ----------

const ruleSelect = `SELECT id,rule_id,name,category,cve_id,description,pattern,target,method,action,severity,enabled,builtin,created_at,updated_at FROM waf_rules`

func (s *Store) CreateRule(r *model.WAFRule) error {
	ts := now()
	res, err := s.db.Exec(`INSERT INTO waf_rules(rule_id,name,category,cve_id,description,pattern,target,method,action,severity,enabled,builtin,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.RuleID, r.Name, r.Category, r.CVEID, r.Description, r.Pattern, r.Target, r.Method, r.Action, r.Severity, boolToInt(r.Enabled), boolToInt(r.Builtin), ts, ts)
	if err != nil {
		return err
	}
	r.ID, _ = res.LastInsertId()
	r.CreatedAt, r.UpdatedAt = ts, ts
	return nil
}

func (s *Store) UpdateRule(r *model.WAFRule) error {
	ts := now()
	_, err := s.db.Exec(`UPDATE waf_rules SET name=?,category=?,cve_id=?,description=?,pattern=?,target=?,method=?,action=?,severity=?,enabled=?,updated_at=? WHERE id=?`,
		r.Name, r.Category, r.CVEID, r.Description, r.Pattern, r.Target, r.Method, r.Action, r.Severity, boolToInt(r.Enabled), ts, r.ID)
	return err
}

func (s *Store) GetRule(id int64) (*model.WAFRule, error) {
	row := s.db.QueryRow(ruleSelect+` WHERE id=?`, id)
	return scanRule(row)
}

func (s *Store) GetRuleByRuleID(ruleID string) (*model.WAFRule, error) {
	row := s.db.QueryRow(ruleSelect+` WHERE rule_id=?`, ruleID)
	return scanRule(row)
}

func (s *Store) ListRules() ([]model.WAFRule, error) {
	return s.queryRules(ruleSelect + ` ORDER BY builtin DESC, id ASC`)
}

func (s *Store) ListEnabledRules() ([]model.WAFRule, error) {
	return s.queryRules(ruleSelect + ` WHERE enabled=1 ORDER BY builtin DESC, id ASC`)
}

func (s *Store) queryRules(q string, args ...interface{}) ([]model.WAFRule, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.WAFRule
	for rows.Next() {
		r, err := scanRule(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteRule(id int64) error {
	if r, err := s.GetRule(id); err == nil && r != nil {
		_, _ = s.db.Exec(`DELETE FROM site_rule_overrides WHERE rule_id=?`, r.RuleID)
	}
	_, err := s.db.Exec(`DELETE FROM waf_rules WHERE id=?`, id)
	return err
}

func scanRule(row rowScanner) (*model.WAFRule, error) {
	var r model.WAFRule
	var en, bi int
	if err := row.Scan(&r.ID, &r.RuleID, &r.Name, &r.Category, &r.CVEID, &r.Description, &r.Pattern, &r.Target, &r.Method, &r.Action, &r.Severity, &en, &bi, &r.CreatedAt, &r.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r.Enabled = en == 1
	r.Builtin = bi == 1
	return &r, nil
}

// ---------- IP rules ----------

const ipSelect = `SELECT id,ip,list_type,reason,expires_at,created_at FROM ip_rules`

func (s *Store) AddIPRule(ip *model.IPRule) error {
	ts := now()
	res, err := s.db.Exec(`INSERT INTO ip_rules(ip,list_type,reason,expires_at,created_at) VALUES(?,?,?,?,?)`,
		ip.IP, ip.ListType, ip.Reason, nullTime(ip.ExpiresAt), ts)
	if err != nil {
		return err
	}
	ip.ID, _ = res.LastInsertId()
	ip.CreatedAt = ts
	return nil
}

func (s *Store) ListIPRules() ([]model.IPRule, error) {
	rows, err := s.db.Query(ipSelect + ` ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.IPRule
	for rows.Next() {
		var r model.IPRule
		var exp sql.NullTime
		if err := rows.Scan(&r.ID, &r.IP, &r.ListType, &r.Reason, &exp, &r.CreatedAt); err != nil {
			return nil, err
		}
		if exp.Valid {
			t := exp.Time
			r.ExpiresAt = &t
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) DeleteIPRule(id int64) error {
	_, err := s.db.Exec(`DELETE FROM ip_rules WHERE id=?`, id)
	return err
}

// ---------- Request log ----------

func (s *Store) InsertRequestLog(l *model.RequestLog) error {
	if l.CreatedAt.IsZero() {
		l.CreatedAt = now()
	}
	res, err := s.db.Exec(`INSERT INTO requests_log(site_id,domain,ip,method,path,status,action,rule_id,rule_name,severity,country,user_agent,latency_ms,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		l.SiteID, l.Domain, l.IP, l.Method, l.Path, l.Status, l.Action, l.RuleID, l.RuleName, l.Severity, l.Country, l.UserAgent, l.LatencyMS, l.CreatedAt)
	if err != nil {
		return err
	}
	l.ID, _ = res.LastInsertId()
	return nil
}

// RequestLogFilter menyaring log pada tabel requests_log.
// AppLogs=true memilih jejak audit aplikasi; false (default) memilih log
// trafik request untuk situs yang terdaftar.
type RequestLogFilter struct {
	Limit   int
	Action  string
	Since   time.Time
	SiteID  int64
	AppLogs bool
	// Filter tambahan untuk pencarian log.
	Domain   string
	IP       string
	Severity string
	Search   string // cocok pada path atau rule_name
	Offset   int
}

// QueryRequestLogs mengembalikan log trafik request situs terdaftar, terbaru
// dulu. Log audit aplikasi tidak disertakan. since nol berarti tanpa batas waktu.
func (s *Store) QueryRequestLogs(limit int, action string, since time.Time) ([]model.RequestLog, error) {
	return s.QueryRequestLogsFiltered(RequestLogFilter{Limit: limit, Action: action, Since: since})
}

// QueryRequestLogsFiltered mengembalikan log trafik situs atau log aplikasi
// sesuai filter, terbaru dulu. Log trafik dibatasi pada situs yang masih
// terdaftar (ada di tabel sites).
func (s *Store) QueryRequestLogsFiltered(f RequestLogFilter) ([]model.RequestLog, error) {
	q := `SELECT id,site_id,domain,ip,method,path,status,action,rule_id,rule_name,severity,country,user_agent,latency_ms,created_at FROM requests_log WHERE 1=1`
	args := []interface{}{}
	if f.AppLogs {
		q += ` AND action='audit'`
	} else {
		q += ` AND action<>'audit' AND domain<>'_dashboard' AND site_id IN (SELECT id FROM sites)`
		if f.SiteID > 0 {
			q += ` AND site_id=?`
			args = append(args, f.SiteID)
		}
	}
	if f.Action != "" {
		q += ` AND action=?`
		args = append(args, f.Action)
	}
	if !f.Since.IsZero() {
		q += ` AND created_at >= ?`
		args = append(args, f.Since.UTC())
	}
	if f.Domain != "" {
		q += ` AND domain=?`
		args = append(args, f.Domain)
	}
	if f.IP != "" {
		q += ` AND ip=?`
		args = append(args, f.IP)
	}
	if f.Severity != "" {
		q += ` AND severity=?`
		args = append(args, f.Severity)
	}
	if f.Search != "" {
		q += ` AND (path LIKE ? OR rule_name LIKE ? OR rule_id LIKE ?)`
		like := "%" + f.Search + "%"
		args = append(args, like, like, like)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	offset := f.Offset
	if offset < 0 {
		offset = 0
	}
	q += ` ORDER BY id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.RequestLog
	for rows.Next() {
		var l model.RequestLog
		if err := rows.Scan(&l.ID, &l.SiteID, &l.Domain, &l.IP, &l.Method, &l.Path, &l.Status, &l.Action, &l.RuleID, &l.RuleName, &l.Severity, &l.Country, &l.UserAgent, &l.LatencyMS, &l.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// CountRequestLogs menghitung total baris yang cocok dengan filter (tanpa
// limit/offset) untuk paginasi.
func (s *Store) CountRequestLogs(f RequestLogFilter) (int, error) {
	q := `SELECT COUNT(*) FROM requests_log WHERE 1=1`
	args := []interface{}{}
	if f.AppLogs {
		q += ` AND action='audit'`
	} else {
		q += ` AND action<>'audit' AND domain<>'_dashboard' AND site_id IN (SELECT id FROM sites)`
		if f.SiteID > 0 {
			q += ` AND site_id=?`
			args = append(args, f.SiteID)
		}
	}
	if f.Action != "" {
		q += ` AND action=?`
		args = append(args, f.Action)
	}
	if !f.Since.IsZero() {
		q += ` AND created_at >= ?`
		args = append(args, f.Since.UTC())
	}
	if f.Domain != "" {
		q += ` AND domain=?`
		args = append(args, f.Domain)
	}
	if f.IP != "" {
		q += ` AND ip=?`
		args = append(args, f.IP)
	}
	if f.Severity != "" {
		q += ` AND severity=?`
		args = append(args, f.Severity)
	}
	if f.Search != "" {
		q += ` AND (path LIKE ? OR rule_name LIKE ? OR rule_id LIKE ?)`
		like := "%" + f.Search + "%"
		args = append(args, like, like, like)
	}
	var n int
	if err := s.db.QueryRow(q, args...).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// CountRequests24h mengembalikan total request 24 jam terakhir.
func (s *Store) CountRequests24h() (total int, blocked int, err error) {
	sep := time.Now().UTC().Add(-24 * time.Hour)
	err = s.db.QueryRow(`SELECT COUNT(*) FROM requests_log WHERE created_at >= ?`, sep).Scan(&total)
	if err != nil {
		return
	}
	err = s.db.QueryRow(`SELECT COUNT(*) FROM requests_log WHERE created_at >= ? AND action IN ('block','challenge')`, sep).Scan(&blocked)
	return
}

// HourlyRequestStats menghasilkan jumlah request per jam untuk grafik.
func (s *Store) HourlyRequestStats(hours int) (map[string][2]int, error) {
	since := time.Now().UTC().Add(-time.Duration(hours) * time.Hour).Truncate(time.Hour)
	// created_at disimpan sebagai RFC3339Nano (mis. 2026-12-28T11:05:03.546518616Z).
	// strftime() SQLite tidak dapat mem-parse 9 digit pecahan detik dan
	// mengembalikan NULL (scan ke string gagal). Karena itu normalisasi ke 19
	// karakter pertama (tanpa pecahan detik/zona) untuk pengelompokan dan filter.
	sinceKey := since.Format("2006-01-02T15:04:05")
	rows, err := s.db.Query(`SELECT strftime('%Y-%m-%dT%H:00:00', substr(created_at, 1, 19)) AS h, COUNT(*),
		SUM(CASE WHEN action IN ('block','challenge') THEN 1 ELSE 0 END)
		FROM requests_log WHERE substr(created_at, 1, 19) >= ? GROUP BY h`, sinceKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][2]int{}
	for rows.Next() {
		var h string
		var c, b int
		if err := rows.Scan(&h, &c, &b); err != nil {
			return nil, err
		}
		out[h] = [2]int{c, b}
	}
	return out, rows.Err()
}

// TopAttackers mengembalikan IP paling banyak memicu blok.
func (s *Store) TopAttackers(limit int) ([]map[string]interface{}, error) {
	rows, err := s.db.Query(`SELECT ip, COUNT(*) c FROM requests_log WHERE action IN ('block','challenge') GROUP BY ip ORDER BY c DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []map[string]interface{}
	for rows.Next() {
		var ip string
		var c int
		if err := rows.Scan(&ip, &c); err != nil {
			return nil, err
		}
		out = append(out, map[string]interface{}{"ip": ip, "count": c})
	}
	return out, rows.Err()
}

// RecentStats mengembalikan ringkasan untuk dashboard.
func (s *Store) RecentStats(withinHours int) (total, blocked, allowed int, err error) {
	since := time.Now().UTC().Add(-time.Duration(withinHours) * time.Hour)
	err = s.db.QueryRow(`SELECT COUNT(*),
		COALESCE(SUM(CASE WHEN action IN ('block','challenge') THEN 1 ELSE 0 END),0),
		COALESCE(SUM(CASE WHEN action='allow' THEN 1 ELSE 0 END),0)
		FROM requests_log WHERE created_at >= ?`, since).Scan(&total, &blocked, &allowed)
	return
}
