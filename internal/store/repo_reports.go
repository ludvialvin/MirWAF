package store

import (
	"database/sql"
	"errors"
	"time"

	"mirwaf/internal/model"
)

// ReportRetentionDays adalah lama laporan disimpan (hari).
const ReportRetentionDays = 90

const reportSelect = `SELECT id,kind,period_start,period_end,status,severity,title,summary,content_json,provider_id,model,created_at FROM ai_reports`

// CreateReport menyimpan laporan baru.
func (s *Store) CreateReport(r *model.AIReport) error {
	if r.CreatedAt.IsZero() {
		r.CreatedAt = now()
	}
	if r.PeriodStart.IsZero() {
		r.PeriodStart = r.CreatedAt
	}
	if r.PeriodEnd.IsZero() {
		r.PeriodEnd = r.CreatedAt
	}
	if r.Kind == "" {
		r.Kind = "interval"
	}
	if r.Status == "" {
		r.Status = "ready"
	}
	res, err := s.db.Exec(`INSERT INTO ai_reports(kind,period_start,period_end,status,severity,title,summary,content_json,provider_id,model,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		r.Kind, r.PeriodStart.UTC(), r.PeriodEnd.UTC(), r.Status, r.Severity, r.Title, r.Summary,
		defaultJSON(r.ContentJSON, "{}"), r.ProviderID, r.Model, r.CreatedAt.UTC())
	if err != nil {
		return err
	}
	r.ID, _ = res.LastInsertId()
	return nil
}

// GetReport mengambil laporan berdasarkan id.
func (s *Store) GetReport(id int64) (*model.AIReport, error) {
	row := s.db.QueryRow(reportSelect+` WHERE id=?`, id)
	return scanReport(row)
}

// ListReports mengembalikan laporan terbaru, opsional difilter kind.
func (s *Store) ListReports(limit int, kind string) ([]model.AIReport, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	q := reportSelect + ` WHERE 1=1`
	args := []interface{}{}
	if kind != "" {
		q += ` AND kind=?`
		args = append(args, kind)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AIReport
	for rows.Next() {
		r, err := scanReport(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// DeleteReport menghapus laporan beserta aksi terkait.
func (s *Store) DeleteReport(id int64) error {
	if _, err := s.db.Exec(`DELETE FROM agent_actions WHERE report_id=?`, id); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM ai_reports WHERE id=?`, id)
	return err
}

// PruneReports menghapus laporan yang lebih tua dari retensi (default 90 hari).
func (s *Store) PruneReports(cutoff time.Time) (int64, error) {
	if cutoff.IsZero() {
		cutoff = time.Now().UTC().AddDate(0, 0, -ReportRetentionDays)
	}
	res, err := s.db.Exec(`DELETE FROM agent_actions WHERE report_id IN (SELECT id FROM ai_reports WHERE created_at < ?)`, cutoff.UTC())
	if err != nil {
		return 0, err
	}
	_ = res
	res, err = s.db.Exec(`DELETE FROM ai_reports WHERE created_at < ?`, cutoff.UTC())
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func scanReport(row rowScanner) (*model.AIReport, error) {
	var r model.AIReport
	if err := row.Scan(&r.ID, &r.Kind, &r.PeriodStart, &r.PeriodEnd, &r.Status, &r.Severity,
		&r.Title, &r.Summary, &r.ContentJSON, &r.ProviderID, &r.Model, &r.CreatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &r, nil
}

// ---------- Agent actions ----------

const actionSelect = `SELECT id,report_id,site_id,kind,title,detail,params,status,result,created_at,updated_at FROM agent_actions`

// CreateAgentAction menyimpan usulan aksi dari agen (default pending).
func (s *Store) CreateAgentAction(a *model.AgentAction) error {
	ts := now()
	if a.Status == "" {
		a.Status = "pending"
	}
	if a.Params == "" {
		a.Params = "{}"
	}
	res, err := s.db.Exec(`INSERT INTO agent_actions(report_id,site_id,kind,title,detail,params,status,result,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		a.ReportID, a.SiteID, a.Kind, a.Title, a.Detail, a.Params, a.Status, a.Result, ts, ts)
	if err != nil {
		return err
	}
	a.ID, _ = res.LastInsertId()
	a.CreatedAt, a.UpdatedAt = ts, ts
	return nil
}

// GetAgentAction mengambil satu aksi.
func (s *Store) GetAgentAction(id int64) (*model.AgentAction, error) {
	row := s.db.QueryRow(actionSelect+` WHERE id=?`, id)
	return scanAction(row)
}

// ListAgentActions mengembalikan aksi terbaru, opsional filter status.
func (s *Store) ListAgentActions(limit int, status string) ([]model.AgentAction, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	q := actionSelect + ` WHERE 1=1`
	args := []interface{}{}
	if status != "" {
		q += ` AND status=?`
		args = append(args, status)
	}
	q += ` ORDER BY id DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.AgentAction
	for rows.Next() {
		a, err := scanAction(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// UpdateAgentActionStatus memperbarui status dan hasil aksi.
func (s *Store) UpdateAgentActionStatus(id int64, status, result string) error {
	_, err := s.db.Exec(`UPDATE agent_actions SET status=?, result=?, updated_at=? WHERE id=?`, status, result, now(), id)
	return err
}

func scanAction(row rowScanner) (*model.AgentAction, error) {
	var a model.AgentAction
	if err := row.Scan(&a.ID, &a.ReportID, &a.SiteID, &a.Kind, &a.Title, &a.Detail, &a.Params,
		&a.Status, &a.Result, &a.CreatedAt, &a.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &a, nil
}
