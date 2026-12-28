package store

import (
	"database/sql"
	"errors"
	"time"

	"mirwaf/internal/model"
)

// ---------- Certificates ----------

const certSelect = `SELECT id,name,domains,cert_pem,key_pem,issuer,not_before,not_after,auto_renew,acme_account_id,created_at,updated_at FROM certificates`

func (s *Store) CreateCertificate(c *model.Certificate) error {
	ts := now()
	res, err := s.db.Exec(`INSERT INTO certificates(name,domains,cert_pem,key_pem,issuer,not_before,not_after,auto_renew,acme_account_id,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		c.Name, c.Domains, c.CertPEM, c.KeyPEM, c.Issuer, nullTime(c.NotBefore), nullTime(c.NotAfter), boolToInt(c.AutoRenew), c.ACMEAccountID, ts, ts)
	if err != nil {
		return err
	}
	c.ID, _ = res.LastInsertId()
	c.CreatedAt, c.UpdatedAt = ts, ts
	return nil
}

func (s *Store) UpdateCertificate(c *model.Certificate) error {
	ts := now()
	_, err := s.db.Exec(`UPDATE certificates SET name=?,domains=?,cert_pem=?,key_pem=?,issuer=?,not_before=?,not_after=?,auto_renew=?,acme_account_id=?,updated_at=? WHERE id=?`,
		c.Name, c.Domains, c.CertPEM, c.KeyPEM, c.Issuer, nullTime(c.NotBefore), nullTime(c.NotAfter), boolToInt(c.AutoRenew), c.ACMEAccountID, ts, c.ID)
	c.UpdatedAt = ts
	return err
}

func (s *Store) GetCertificate(id int64) (*model.Certificate, error) {
	row := s.db.QueryRow(certSelect+` WHERE id=?`, id)
	return scanCert(row)
}

func (s *Store) ListCertificates() ([]model.Certificate, error) {
	rows, err := s.db.Query(certSelect + ` ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Certificate
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *c)
	}
	return out, rows.Err()
}

// DueForRenew mengembalikan sertifikat auto_renew yang habis dalam N hari.
func (s *Store) DueForRenew(withinDays int) ([]model.Certificate, error) {
	all, err := s.ListCertificates()
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().AddDate(0, 0, withinDays)
	var out []model.Certificate
	for _, c := range all {
		if c.AutoRenew && c.NotAfter != nil && c.NotAfter.Before(cutoff) {
			out = append(out, c)
		}
	}
	return out, nil
}

func (s *Store) DeleteCertificate(id int64) error {
	_, err := s.db.Exec(`DELETE FROM certificates WHERE id=?`, id)
	return err
}

func scanCert(row rowScanner) (*model.Certificate, error) {
	var c model.Certificate
	var nb, na sql.NullTime
	var auto int
	var acc sql.NullInt64
	if err := row.Scan(&c.ID, &c.Name, &c.Domains, &c.CertPEM, &c.KeyPEM, &c.Issuer, &nb, &na, &auto, &acc, &c.CreatedAt, &c.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if nb.Valid {
		t := nb.Time
		c.NotBefore = &t
	}
	if na.Valid {
		t := na.Time
		c.NotAfter = &t
		c.DaysLeft = int(time.Until(t).Hours() / 24)
	}
	if acc.Valid {
		id := acc.Int64
		c.ACMEAccountID = &id
	}
	c.AutoRenew = auto == 1
	return &c, nil
}

// ---------- ACME accounts ----------

const acmeSelect = `SELECT id,name,email,provider,directory_url,account_key,registered,created_at,updated_at FROM acme_accounts`

func (s *Store) CreateACMEAccount(a *model.ACMEAccount) error {
	ts := now()
	res, err := s.db.Exec(`INSERT INTO acme_accounts(name,email,provider,directory_url,account_key,registered,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?)`,
		a.Name, a.Email, a.Provider, a.DirectoryURL, a.AccountKey, boolToInt(a.Registered), ts, ts)
	if err != nil {
		return err
	}
	a.ID, _ = res.LastInsertId()
	a.CreatedAt, a.UpdatedAt = ts, ts
	return nil
}

func (s *Store) UpdateACMEAccount(a *model.ACMEAccount) error {
	ts := now()
	_, err := s.db.Exec(`UPDATE acme_accounts SET name=?,email=?,provider=?,directory_url=?,account_key=?,registered=?,updated_at=? WHERE id=?`,
		a.Name, a.Email, a.Provider, a.DirectoryURL, a.AccountKey, boolToInt(a.Registered), ts, a.ID)
	return err
}

func (s *Store) GetACMEAccount(id int64) (*model.ACMEAccount, error) {
	row := s.db.QueryRow(acmeSelect+` WHERE id=?`, id)
	return scanACME(row)
}

func (s *Store) ListACMEAccounts() ([]model.ACMEAccount, error) {
	rows, err := s.db.Query(acmeSelect + ` ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ACMEAccount
	for rows.Next() {
		a, err := scanACME(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (s *Store) DeleteACMEAccount(id int64) error {
	_, err := s.db.Exec(`DELETE FROM acme_accounts WHERE id=?`, id)
	return err
}

func scanACME(row rowScanner) (*model.ACMEAccount, error) {
	var a model.ACMEAccount
	var reg int
	if err := row.Scan(&a.ID, &a.Name, &a.Email, &a.Provider, &a.DirectoryURL, &a.AccountKey, &reg, &a.CreatedAt, &a.UpdatedAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	a.Registered = reg == 1
	return &a, nil
}
